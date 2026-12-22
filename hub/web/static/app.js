'use strict';

const REFRESH_MS = 15000;
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const pill = (s) => `<span class="pill ${esc(s)}">${esc(s)}</span>`;
const sev = (s) => `<span class="sev ${esc(s)}">${esc(s)}</span>`;
const wlName = (w) => `${esc(w.namespace)}/${esc(w.kind)}/${esc(w.name)}`;

async function get(path) {
  const r = await fetch(path, { cache: 'no-store' });
  if (r.status === 401) { window.location.href = '/auth/login'; throw new Error('signing in'); }
  if (!r.ok) throw new Error(`${path}: ${r.status}`);
  return r.json();
}

// Signed-in user (SSO) in the header.
fetch('/api/v1/me', { cache: 'no-store' }).then((r) => (r.ok ? r.json() : null)).then((me) => {
  if (!me || !me.sso) return;
  const u = me.user;
  const el = document.createElement('span');
  el.className = 'muted small';
  el.style.marginLeft = 'auto';
  el.innerHTML = `${esc(u.email)} · ${esc(u.role)}${u.namespaces ? ` (${u.namespaces.map(esc).join(', ')})` : ''} · <a href="/auth/logout">sign out</a>`;
  document.querySelector('header').appendChild(el);
}).catch(() => {});

function table(el, head, rows, empty) {
  if (!rows.length) {
    el.innerHTML = `<tbody><tr><td class="empty">${esc(empty)}</td></tr></tbody>`;
    return;
  }
  el.innerHTML = `<thead><tr>${head.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody>`;
}

function findingRow(f, withWorkload = true) {
  return `<tr>
    <td>${f.link ? `<a href="${esc(f.link)}" target="_blank" rel="noopener">${esc(f.cve)}</a>` : esc(f.cve)}<div class="ev">${esc(f.title)}</div></td>
    <td>${sev(f.severity)}</td>
    <td>${pill(f.status)}${f.traced ? '<div class="ev">function-traced</div>' : ''}</td>
    ${withWorkload ? `<td>${wlName(f.workload)}<div class="ev">${esc(f.container)}</div></td>` : `<td>${esc(f.container)}</td>`}
    <td>${esc(f.package)} <span class="ev">${esc(f.installedVersion)}</span>${f.fixedVersion ? `<div class="ev">fix: ${esc(f.fixedVersion)}</div>` : ''}</td>
    <td class="ev">${(f.evidence || []).map(esc).join('<br>')}</td>
  </tr>`;
}

// ---- Overview ----
async function loadOverview() {
  const [s, wls] = await Promise.all([get('/api/v1/summary'), get('/api/v1/workloads')]);
  const reachable = s.findings.executed + s.findings.loaded;
  const card = (v, l, alert) => `<div class="card${alert ? ' alert' : ''}"><div class="v">${v}</div><div class="l">${l}</div></div>`;
  $('cards').innerHTML = [
    card(s.clusters, 'clusters'),
    card(`${s.nodesWithAgent}/${s.nodes}`, 'nodes with a live agent', s.nodesWithAgent < s.nodes),
    card(s.workloads, `workloads (${s.scannedWorkloads} scanned)`),
    card(s.pods, 'pods'),
    card(s.uniqueCVEs, 'unique CVEs found'),
    card(s.findings.executed, 'findings executed', s.findings.executed > 0),
    card(s.findings.loaded, 'findings loaded', s.findings.loaded > 0),
    card(s.findings.notLoaded, 'findings never loaded'),
    card(s.findings.unknown, 'findings unknown'),
    card(`${s.guarded}/${reachable}`, 'reachable findings guarded', reachable > s.guarded),
  ].join('');

  const order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
  const max = Math.max(1, ...order.map((k) => s.reachableBySeverity[k] || 0));
  $('sevbars').innerHTML = order.map((k) => {
    const n = s.reachableBySeverity[k] || 0;
    return `<div class="sevbar"><span class="sev ${k}">${k}</span><div class="bar ${k}" style="width:${(n / max) * 100}%"></div><span class="num">${n}</span></div>`;
  }).join('');

  table($('top-workloads'), ['Workload', 'Reachable critical', 'Reachable high', 'Executed', 'Loaded', 'Total CVEs'],
    wls.filter((w) => w.counts.total > 0).slice(0, 8).map((w) => `<tr>
      <td>${wlName(w)}</td><td class="num">${w.reachableCritical}</td><td class="num">${w.reachableHigh}</td>
      <td class="num">${w.counts.executed}</td><td class="num">${w.counts.loaded}</td><td class="num">${w.counts.total}</td></tr>`),
    'No scanned workloads yet. Trivy Operator may still be scanning.');
  $('updated').textContent = `updated ${new Date(s.generatedAt).toLocaleTimeString()}`;
}

// ---- Risk queue ----
async function loadRisk() {
  const fs = await get('/api/v1/risk?limit=300');
  table($('risk-table'), ['CVE', 'Severity', 'Status', 'Workload', 'Package', 'Evidence'], fs.map((f) => findingRow(f)),
    'Nothing reachable yet. Either no CVEs are loaded, or agents have not reported.');
}

// ---- Remediation ----
const evLabel = {
  'detected': 'detected', 'guarded': 'guarded', 'unguarded': 'unguarded', 'attack-refused': 'attack refused',
  'attack-logged': 'attack logged', 'decoy-opened': 'decoy opened', 'quarantined': 'quarantined', 'released': 'released',
  'profile-changed': 'profile', 'image-changed': 'rollout', 'fixed': 'fixed', 'reopened': 'reopened',
  'workload-removed': 'removed', 'container-restarted': 'restart',
};
const fmtT = (t) => (t ? new Date(t).toLocaleString() : '—');
async function loadRemediation() {
  const ns = $('rem-ns').value.trim();
  const v = await get(`/api/v1/remediation${ns ? `?namespace=${encodeURIComponent(ns)}` : ''}`);
  const s = v.summary || {};
  const card = (n, l, alert) => `<div class="card${alert ? ' alert' : ''}"><div class="v">${n || 0}</div><div class="l">${l}</div></div>`;
  $('rem-cards').innerHTML = [card(s.reachable, 'reachable, unguarded', s.reachable > 0), card(s.guarded, 'guarded (blocked)'),
    card(s.fixed, 'fixed'), card(s.gone, 'workload removed')].join('');
  if (!v.workloads.length) {
    $('rem-list').innerHTML = '<p class="empty">No reachable vulnerabilities tracked yet.</p>';
    return;
  }
  const issueRow = (i) => `<tr>
      <td>${i.link ? `<a href="${esc(i.link)}" target="_blank" rel="noopener">${esc(i.cve)}</a>` : esc(i.cve)}<div class="ev">${esc(i.package)} ${esc(i.installedVersion)}${i.fixedVersion ? ` → fix ${esc(i.fixedVersion)}` : ''}${i.traced ? ' · function-traced' : ''}</div></td>
      <td>${sev(i.severity)}</td><td>${pill(i.state)}</td>
      <td>${pill(i.reach)}<div class="ev">${esc(i.evidence)}</div></td>
      <td class="ev">${fmtT(i.detectedAt)}<br>${esc(i.container)} · ${esc(i.image)}</td>
      <td class="ev">${fmtT(i.guardedAt)}</td>
      <td class="ev">${i.fixedAt ? `${fmtT(i.fixedAt)}<br>now ${esc(i.fixedImage)}` : '—'}</td></tr>`;
  const SHOW = 8;
  $('rem-list').innerHTML = v.workloads.map((w, n) => {
    const attacks = w.events.filter((e) => e.type === 'attack-refused' || e.type === 'attack-logged').reduce((a, e) => a + e.count, 0);
    const decoys = w.events.filter((e) => e.type === 'decoy-opened').reduce((a, e) => a + e.count, 0);
    const quarantines = w.events.filter((e) => e.type === 'quarantined').length;
    const rows = w.issues.map(issueRow);
    return `<div class="rem">
    <h3>${wlName(w.workload)} ${pill(w.state)} <span class="ev">${Object.entries(w.counts).map(([k, c]) => `${c} ${esc(k)}`).join(' · ')}${attacks ? ` · <b class="bad">${attacks} attack(s) refused/logged</b>` : ''}${decoys ? ` · <b class="bad">${decoys} decoy alert(s)</b>` : ''}${quarantines ? ` · ${quarantines} quarantine(s)` : ''}</span></h3>
    <table><thead><tr><th>CVE</th><th>Severity</th><th>State</th><th>Reach</th><th>Detected</th><th>Guarded</th><th>Fixed</th></tr></thead>
    <tbody>${rows.slice(0, SHOW).join('')}</tbody>
    ${rows.length > SHOW ? `<tbody class="more" id="more-${n}" hidden>${rows.slice(SHOW).join('')}</tbody>` : ''}</table>
    ${rows.length > SHOW ? `<button class="mode showmore" data-n="${n}">show all ${rows.length} issues</button>` : ''}
    <details${w.state === 'fixed' || w.state === 'gone' ? '' : ' open'}><summary>Timeline (${w.events.length})</summary><ol class="timeline">
    ${w.events.map((e) => `<li><span class="when">${fmtT(e.time)}${e.count > 1 ? ` <span class="ev">×${e.count}, last ${new Date(e.last).toLocaleTimeString()}</span>` : ''}</span>
      <span class="evt ${esc(e.type)}">${esc(evLabel[e.type] || e.type)}</span> ${esc(e.detail)}${e.by ? ` <span class="ev">by ${esc(e.by)}</span>` : ''}</li>`).join('')}
    </ol></details></div>`;
  }).join('');
  for (const b of document.querySelectorAll('button.showmore')) {
    const label = b.textContent;
    b.onclick = () => { const t = $(`more-${b.dataset.n}`); t.hidden = !t.hidden; b.textContent = t.hidden ? label : 'show fewer'; };
  }
}

// ---- Workloads ----
let selected = null;
async function loadWorkloads() {
  const wls = await get('/api/v1/workloads');
  table($('wl-table'), ['Workload', 'Pods', 'Containers', 'Exec', 'Loaded', 'Unknown', 'Not loaded', 'Total'],
    wls.map((w) => `<tr class="click" data-w="${esc(JSON.stringify([w.namespace, w.kind, w.name]))}">
      <td>${wlName(w)}<div class="ev">${esc((w.nodes || []).join(', '))}</div></td>
      <td class="num">${w.pods}</td>
      <td>${(w.containers || []).map((c) => `${esc(c.name)} <span class="ev">${esc(c.image)}${c.scanned ? '' : ' · not scanned'} · ${c.observations} obs</span>`).join('<br>')}</td>
      <td class="num">${w.counts.executed}</td><td class="num">${w.counts.loaded}</td>
      <td class="num">${w.counts.unknown}</td><td class="num">${w.counts.notLoaded}</td><td class="num">${w.counts.total}</td></tr>`),
    'No workloads.');
  for (const tr of $('wl-table').querySelectorAll('tr.click')) {
    tr.onclick = () => { selected = JSON.parse(tr.dataset.w); loadWorkloadDetail(); };
  }
  if (selected) loadWorkloadDetail();
}

async function loadWorkloadDetail() {
  const [ns, kind, name] = selected;
  const el = $('wl-detail');
  try {
    const d = await get(`/api/v1/workloads/${encodeURIComponent(ns)}/${encodeURIComponent(kind)}/${encodeURIComponent(name)}`);
    el.innerHTML = `<div class="detail"><h2>${wlName(d)}</h2><table id="wl-findings"></table></div>`;
    table($('wl-findings'), ['CVE', 'Severity', 'Status', 'Container', 'Package', 'Evidence'],
      (d.findings || []).map((f) => findingRow(f, false)), 'No findings for this workload.');
  } catch (e) {
    el.innerHTML = `<div class="detail empty">${esc(e.message)}</div>`;
  }
}

// ---- CVE explorer ----
async function loadCVEs() {
  const q = $('cve-q').value.trim();
  const cs = await get(`/api/v1/cves?limit=200${q ? `&q=${encodeURIComponent(q)}` : ''}`);
  table($('cve-table'), ['CVE', 'Severity', 'Worst status', 'Packages', 'Where'],
    cs.map((c) => `<tr>
      <td>${c.link ? `<a href="${esc(c.link)}" target="_blank" rel="noopener">${esc(c.cve)}</a>` : esc(c.cve)}<div class="ev">${esc(c.title)}</div></td>
      <td>${sev(c.severity)}</td><td>${pill(c.worst)}</td><td>${esc(c.packages.join(', '))}</td>
      <td>${c.findings.map((f) => `${wlName(f.workload)} · ${esc(f.container)} ${pill(f.status)}`).join('<br>')}</td></tr>`),
    q ? 'No CVE matches.' : 'No CVEs found yet.');
}

// ---- Policies ----
async function post(path, body) {
  const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
  if (r.status === 401) { window.location.href = '/auth/login'; throw new Error('signing in'); }
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}

// ---- AI review of profiles ----
let reviewOpen = null; // "ns/name" whose review panel is shown
let reviewPoll = null;
const pkey = (p) => `${p.namespace}/${p.name}`;
const ppath = (ns, name) => `/api/v1/profiles/${encodeURIComponent(ns)}/${encodeURIComponent(name)}`;

function reviewCell(p, info, rv) {
  if (!info.enabled) return '<span class="ev">not configured</span>';
  const running = rv && rv.status === 'running';
  let st = '<span class="ev">not reviewed</span>';
  if (running) st = '<span class="ev">reviewing…</span>';
  else if (rv && rv.status === 'failed') st = `<span class="bad">failed</span>`;
  else if (rv) {
    const pending = rv.recommendations.filter((r) => r.status === 'pending').length;
    st = `${pill(rv.verdict)}${pending ? ` <b>${pending}</b> to decide` : ''}`;
  }
  return `${st}<div style="margin-top:6px"><button class="mode review" data-ns="${esc(p.namespace)}" data-name="${esc(p.name)}" ${running ? 'disabled' : ''}>${rv ? 're-review' : 'review'}</button>
    ${rv ? ` <button class="mode show-review${reviewOpen === pkey(p) ? ' on' : ''}" data-key="${esc(pkey(p))}">details</button>` : ''}</div>`;
}

function recEntry(r) {
  if (r.action === 'set_mode') return `mode → <b>${esc(r.mode)}</b>`;
  if (r.action === 'note') return '<span class="ev">note</span>';
  return `<code>${esc(r.kind)}:${esc(r.value)}</code>`;
}

function renderReview(rv, info) {
  const el = $('review-panel');
  if (!rv) { el.innerHTML = ''; el.style.display = 'none'; return; }
  el.style.display = 'block';
  const verb = { exclude: 'Remove + never learn', allow: 'Allow', set_mode: 'Change mode', note: 'Note' };
  const rows = rv.recommendations.map((r) => `<tr>
      <td><span class="sev ${r.risk === 'high' ? 'CRITICAL' : r.risk === 'medium' ? 'MEDIUM' : 'LOW'}">${esc(r.risk)}</span></td>
      <td>${esc(verb[r.action] || r.action)}</td><td>${recEntry(r)}</td><td>${esc(r.reason)}</td>
      <td>${pill(r.status)}${r.note ? `<div class="ev">${esc(r.note)}</div>` : ''}${r.by ? `<div class="ev">${esc(r.by)} · ${esc(r.at)}</div>` : ''}</td>
      <td>${r.status === 'pending' ? `<button class="mode rec" data-id="${r.id}" data-d="apply">apply</button> ` : ''}${['pending', 'info', 'invalid'].includes(r.status) ? `<button class="mode rec" data-id="${r.id}" data-d="dismiss">dismiss</button>` : ''}</td></tr>`);
  el.innerHTML = `<h3>AI review: ${esc(rv.namespace)}/${esc(rv.name)} ${rv.verdict ? pill(rv.verdict) : ''}</h3>
    <p class="ev">${esc(rv.model)} · requested by ${esc(rv.requestedBy)} · ${esc(rv.created)} · profile was in <b>${esc(rv.mode)}</b>
      ${rv.redactedIPs ? ' · IP addresses redacted' : ''}${rv.inputTokens ? ` · ${rv.inputTokens} in / ${rv.outputTokens} out tokens` : ''}</p>
    ${rv.status === 'failed' ? `<p class="bad">${esc(rv.error)}</p>` : `<p>${esc(rv.summary || 'Reviewing…')}</p>`}
    <p class="ev">The reviewer only advises. Apply checks each recommendation against the profile as it is now; it can never switch a profile to block.</p>
    <table><thead><tr><th>Risk</th><th>Action</th><th>Entry</th><th>Reason</th><th>Status</th><th></th></tr></thead>
    <tbody>${rows.join('') || '<tr><td class="empty" colspan="6">No recommendations.</td></tr>'}</tbody></table>
    <p><span id="rec-msg" class="muted small"></span></p>`;
  for (const b of el.querySelectorAll('button.rec')) {
    b.onclick = async () => {
      try {
        await post(`${ppath(rv.namespace, rv.name)}/recommendation`, { review: rv.id, id: Number(b.dataset.id), decision: b.dataset.d });
      } catch (e) { $('ks-msg').textContent = e.message; }
      loadPolicies();
    };
  }
}

async function loadPolicies() {
  const [ps, info, reviews] = await Promise.all([get('/api/v1/profiles'), get('/api/v1/reviewer'), get('/api/v1/reviews')]);
  const latest = {};
  for (const rv of reviews) if (!latest[`${rv.namespace}/${rv.name}`]) latest[`${rv.namespace}/${rv.name}`] = rv;
  const modes = ['learn', 'watch', 'block', 'off'];
  const list = (p, kind, items) => items.length ? items.map((e) =>
    `<code>${esc(e)}</code> <button class="x" title="remove and never learn again" data-ns="${esc(p.namespace)}" data-name="${esc(p.name)}" data-kind="${kind}" data-value="${esc(e)}">×</button>`).join('<br>') : '<span class="ev">none</span>';
  table($('profile-table'), ['Workload', 'Mode', 'AI review', 'Programs (exec)', 'Connections', 'Write dirs', 'Decoys', 'Drift', 'Learning'],
    ps.map((p) => `<tr>
      <td>${wlName(p.workload)}<div class="ev">${esc(p.name)}</div></td>
      <td>${pill(p.mode)}${p.canary ? ' <span class="ev">canary</span>' : ''}<div style="margin-top:6px">${modes.map((m) =>
        `<button class="mode${m === p.mode ? ' on' : ''}" data-ns="${esc(p.namespace)}" data-name="${esc(p.name)}" data-mode="${m}">${m}</button>`).join(' ')}</div>
        <div style="margin-top:6px"><button class="capture${p.capture ? ' on' : ''}" data-ns="${esc(p.namespace)}" data-name="${esc(p.name)}" data-on="${p.capture ? '0' : '1'}" title="attack recorder: capture inbound requests">capture ${p.capture ? 'on' : 'off'}</button></div></td>
      <td>${reviewCell(p, info, latest[pkey(p)])}</td>
      <td>${list(p, 'exec', p.exec)}</td><td>${list(p, 'connect', p.connect)}</td><td>${list(p, 'write', p.write)}</td>
      <td><input class="decoys" placeholder="/root/.aws/credentials, ..." value="${esc(p.decoys.join(', '))}" data-ns="${esc(p.namespace)}" data-name="${esc(p.name)}">
        <div style="margin-top:4px"><label class="ev"><input type="checkbox" class="autoq" ${p.autoQuarantine ? 'checked' : ''}> quarantine on open</label>
        <button class="save-decoys">save</button></div></td>
      <td>${p.drift.length ? p.drift.map((e) => `<code class="bad">${esc(e)}</code>`).join('<br>') : '<span class="ev">none</span>'}</td>
      <td class="ev">${p.learningWarning ? `<div class="bad">${esc(p.learningWarning)}</div>` : ''}since ${esc(p.learningSince)}${p.approvedAt ? `<br>approved ${esc(p.approvedAt)}` : ''}${p.excluded.length ? `<br>excluded: ${p.excluded.map(esc).join(', ')}` : ''}</td></tr>`),
    'No profiles yet. The hub creates one per workload within a few seconds.');
  for (const b of $('profile-table').querySelectorAll('button.x')) {
    b.onclick = async () => {
      try { await post(`/api/v1/profiles/${encodeURIComponent(b.dataset.ns)}/${encodeURIComponent(b.dataset.name)}/exclude`, { kind: b.dataset.kind, value: b.dataset.value }); }
      catch (e) { $('ks-msg').textContent = e.message; }
      loadPolicies();
    };
  }
  for (const b of $('profile-table').querySelectorAll('button.save-decoys')) {
    b.onclick = async () => {
      const td = b.closest('td'), inp = td.querySelector('input.decoys');
      const decoys = inp.value.split(',').map((x) => x.trim()).filter(Boolean);
      try {
        await post(`/api/v1/profiles/${encodeURIComponent(inp.dataset.ns)}/${encodeURIComponent(inp.dataset.name)}/decoys`, { decoys, autoQuarantine: td.querySelector('input.autoq').checked });
        $('ks-msg').textContent = `Decoys saved for ${inp.dataset.name}.`;
      } catch (e) { $('ks-msg').textContent = e.message; }
      loadPolicies();
    };
  }
  for (const b of $('profile-table').querySelectorAll('button.capture')) {
    b.onclick = async () => {
      try { await post(`/api/v1/profiles/${encodeURIComponent(b.dataset.ns)}/${encodeURIComponent(b.dataset.name)}/capture`, { capture: b.dataset.on === '1' }); }
      catch (e) { $('ks-msg').textContent = e.message; }
      loadPolicies();
    };
  }
  for (const b of $('profile-table').querySelectorAll('button.review')) {
    b.onclick = async () => {
      try {
        await post(`${ppath(b.dataset.ns, b.dataset.name)}/review`);
        reviewOpen = `${b.dataset.ns}/${b.dataset.name}`;
      } catch (e) { $('ks-msg').textContent = e.message; }
      loadPolicies();
    };
  }
  for (const b of $('profile-table').querySelectorAll('button.show-review')) {
    b.onclick = () => { reviewOpen = reviewOpen === b.dataset.key ? null : b.dataset.key; loadPolicies(); };
  }
  renderReview(reviewOpen && latest[reviewOpen], info);
  // Poll faster while a review runs.
  clearTimeout(reviewPoll);
  if (current === 'policies' && reviews.some((rv) => rv.status === 'running')) reviewPoll = setTimeout(loadPolicies, 3000);
  for (const b of $('profile-table').querySelectorAll('button.mode:not(.review):not(.show-review)')) {
    b.onclick = async () => {
      if (b.dataset.mode === 'block' && !confirmBlock(b.dataset.name)) return;
      try { await post(`/api/v1/profiles/${encodeURIComponent(b.dataset.ns)}/${encodeURIComponent(b.dataset.name)}/mode`, { mode: b.dataset.mode }); }
      catch (e) { $('ks-msg').textContent = e.message; }
      loadPolicies();
    };
  }
}

// Inline confirmation (no browser dialog): a second click within 5s confirms.
let armed = null;
function confirmBlock(name, msgEl = 'ks-msg', what = `"block" again within 5s to enforce ${name}`) {
  if (armed && armed.name === name && Date.now() - armed.at < 5000) { armed = null; return true; }
  armed = { name, at: Date.now() };
  $(msgEl).textContent = `Click ${what}.`;
  return false;
}

$('killswitch').onclick = async () => {
  try {
    const r = await post('/api/v1/killswitch');
    $('ks-msg').textContent = `${r.switchedToWatch} profile(s) moved to watch.`;
  } catch (e) { $('ks-msg').textContent = e.message; }
  loadPolicies();
};

// ---- AI triage (Attacks tab) ----
let triageOpen = null; // "ns/name" whose triage panel is shown
let triagePoll = null;
const critClass = { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW', info: 'UNKNOWN' };

async function loadTriage() {
  const [info, triages, viols] = await Promise.all([get('/api/v1/triage'), get('/api/v1/triages'), get('/api/v1/violations')]);
  const since = Date.now() - 24 * 3600 * 1000;
  const byProfile = {};
  for (const v of viols) {
    if (!v.profile || new Date(v.time).getTime() < since) continue;
    const g = byProfile[v.profile] || (byProfile[v.profile] = { n: 0, actions: {}, last: v.time });
    g.n++; g.actions[v.action] = (g.actions[v.action] || 0) + 1;
    if (v.time > g.last) g.last = v.time;
  }
  const latest = {};
  for (const t of triages) if (!latest[`${t.namespace}/${t.name}`]) latest[`${t.namespace}/${t.name}`] = t;
  const keys = [...new Set([...Object.keys(byProfile), ...Object.keys(latest)])].sort();
  $('triage-note').textContent = info.enabled
    ? `${info.model} · knowledge ${info.knowledgeVersion}${info.auto ? ' · auto triage on' : ''}${info.redactIPs ? ' · IP addresses redacted' : ''}`
    : 'Not configured: set ANTHROPIC_API_KEY on the hub (Helm: reviewer.enabled).';
  table($('triage-table'), ['Workload (profile)', 'Violations, 24 h', 'Criticality', 'Verdict', 'Open actions', ''],
    keys.map((k) => {
      const g = byProfile[k], t = latest[k];
      const [ns, name] = k.split('/');
      const open = t ? t.actions.filter((a) => a.status === 'pending' || a.status === 'todo').length : 0;
      const running = t && t.status === 'running';
      return `<tr>
        <td>${esc(k)}</td>
        <td>${g ? `${g.n} <span class="ev">${Object.entries(g.actions).map(([a, n]) => `${esc(a)} ${n}`).join(', ')}</span>` : '<span class="ev">none</span>'}</td>
        <td>${running ? '<span class="ev">triaging…</span>' : t && t.status === 'failed' ? '<span class="bad">failed</span>' : t ? `<span class="sev ${critClass[t.criticality]}">${esc(t.criticality)}</span> <span class="ev">${esc(t.confidence)} confidence</span>` : '—'}</td>
        <td>${t && t.verdict ? `${pill(t.verdict)} <span class="ev">${esc(t.stage)}</span>` : ''}</td>
        <td class="num">${open || ''}</td>
        <td>${info.enabled ? `<button class="mode triage" data-ns="${esc(ns)}" data-name="${esc(name)}" ${running || !g ? 'disabled' : ''}>${t ? 're-triage' : 'triage'}</button>` : ''}
          ${t ? ` <button class="mode show-triage${triageOpen === k ? ' on' : ''}" data-key="${esc(k)}">details</button>` : ''}</td></tr>`;
    }),
    'No violations in the last 24 hours.');
  for (const b of $('triage-table').querySelectorAll('button.triage')) {
    b.onclick = async () => {
      try { await post(`${ppath(b.dataset.ns, b.dataset.name)}/triage`); triageOpen = `${b.dataset.ns}/${b.dataset.name}`; }
      catch (e) { $('triage-msg').textContent = e.message; }
      loadTriage();
    };
  }
  for (const b of $('triage-table').querySelectorAll('button.show-triage')) {
    b.onclick = () => { triageOpen = triageOpen === b.dataset.key ? null : b.dataset.key; loadTriage(); };
  }
  renderTriage(triageOpen && latest[triageOpen]);
  clearTimeout(triagePoll);
  if (current === 'attacks' && triages.some((t) => t.status === 'running')) triagePoll = setTimeout(loadTriage, 3000);
}

function renderTriage(t) {
  const el = $('triage-panel');
  if (!t) { el.style.display = 'none'; el.innerHTML = ''; return; }
  el.style.display = 'block';
  const prio = { now: 'CRITICAL', today: 'MEDIUM', later: 'LOW' };
  const rows = t.actions.map((a) => `<tr>
      <td><span class="sev ${prio[a.priority]}">${esc(a.priority)}</span></td>
      <td><b>${esc(a.title)}</b>${a.target ? ` <code>${esc(a.target)}</code>` : ''}${a.hub ? '' : ' <span class="ev">(manual)</span>'}${a.disruptive ? ' <span class="bad small">disruptive</span>' : ''}</td>
      <td>${esc(a.reason)}</td>
      <td>${pill(a.status)}${a.note ? `<div class="ev">${esc(a.note)}</div>` : ''}${a.by ? `<div class="ev">${esc(a.by)} · ${esc(a.at)}</div>` : ''}</td>
      <td>${a.status === 'pending' ? `<button class="mode tact" data-id="${a.id}" data-d="apply" data-x="${a.disruptive ? 1 : 0}">apply</button> ` : ''}${a.status === 'todo' ? `<button class="mode tact" data-id="${a.id}" data-d="done">done</button> ` : ''}${['pending', 'todo', 'invalid'].includes(a.status) ? `<button class="mode tact" data-id="${a.id}" data-d="dismiss">dismiss</button>` : ''}</td></tr>`);
  el.innerHTML = `<h3>AI triage: ${esc(t.namespace)}/${esc(t.name)} ${t.criticality ? `<span class="sev ${critClass[t.criticality]}">${esc(t.criticality)}</span>` : ''} ${t.verdict ? pill(t.verdict) : ''}</h3>
    <p class="ev">${esc(t.model)} · requested by ${esc(t.requestedBy)} · ${esc(t.created)} · ${t.events} violations · knowledge ${esc(t.knowledgeVersion)}
      ${t.tokens && t.tokens[0] ? ` · ${t.tokens[0]} in (${t.tokens[2]} cached) / ${t.tokens[1]} out tokens` : ''}</p>
    ${t.status === 'failed' ? `<p class="bad">${esc(t.error)}</p>` : `<p>${esc(t.summary || 'Triaging…')}</p>`}
    ${t.evidence.length ? `<h4>Evidence</h4><ul>${t.evidence.map((e) => `<li><b>${esc(e.title)}</b> <span class="ev">${esc(e.capability)}</span>: ${esc(e.detail)}</li>`).join('')}</ul>` : ''}
    ${t.blindSpots.length ? `<h4>Blind spots</h4><ul>${t.blindSpots.map((b) => `<li><b>${esc(b.title)}</b>: ${esc(b.detail)}</li>`).join('')}</ul>` : ''}
    <h4>Next actions</h4>
    <p class="ev">The triage only advises. Apply carries out a hub action after checking it again; manual actions are marked done by a person.</p>
    <table><thead><tr><th>Priority</th><th>Action</th><th>Why</th><th>Status</th><th></th></tr></thead>
    <tbody>${rows.join('') || '<tr><td class="empty" colspan="5">No actions.</td></tr>'}</tbody></table>`;
  for (const b of el.querySelectorAll('button.tact')) {
    b.onclick = async () => {
      if (b.dataset.d === 'apply' && b.dataset.x === '1' && !confirmBlock(`triage:${t.id}:${b.dataset.id}`, 'triage-msg', '"apply" again within 5s to carry out this disruptive action')) return;
      try { await post(`${ppath(t.namespace, t.name)}/triage-action`, { triage: t.id, id: Number(b.dataset.id), decision: b.dataset.d }); }
      catch (e) { $('triage-msg').textContent = e.message; }
      loadTriage();
    };
  }
}

// ---- Attacks ----
async function loadAttacks() {
  loadTriage().catch((e) => { $('triage-msg').textContent = e.message; });
  const as = await get('/api/v1/attacks?limit=100');
  table($('attack-table'), ['Time', 'Workload / pod', 'Violation', 'Trigger request', 'Captured', ''],
    as.map((a) => {
      const base = `/api/v1/attacks/${encodeURIComponent(a.namespace)}/${encodeURIComponent(a.name)}`;
      return `<tr>
      <td>${new Date(a.created).toLocaleString()}</td>
      <td>${wlName(a.workload)}<div class="ev">${esc(a.pod)}</div></td>
      <td>${pill(a.violation.action)} ${esc(a.violation.kind)} <code>${esc(a.violation.path)}</code><div class="ev">by ${esc(a.violation.comm)}</div></td>
      <td><code>${esc(a.trigger || '—')}</code></td>
      <td class="ev">${a.requests} requests, ${a.events} events</td>
      <td><button class="view" data-url="${base}">View</button> ${a.requests ? `<a class="btn" href="${base}/testcase">Download test case</a>` : ''}</td></tr>`;
    }),
    'No recorded attacks. Turn capture on for a workload in the Policies tab.');
  for (const b of $('attack-table').querySelectorAll('button.view')) {
    b.onclick = async () => {
      const d = $('attack-detail');
      const a = await get(b.dataset.url);
      const reqs = a.spec.requests.map((r, i) => `--- request ${i}${i === a.spec.trigger ? ' (trigger)' : ''} ${r.time}\n${r.text || '[binary ' + (r.raw || '').length + ' base64 chars]'}`).join('\n');
      const evs = a.spec.events.map((e) => `${e.time}  ${e.kind.padEnd(9)} ${e.detail}`).join('\n');
      d.textContent = `${a.namespace}/${a.name}\n\n== events (oldest first)\n${evs}\n\n== requests\n${reqs}`;
      d.hidden = false;
      d.scrollIntoView({ behavior: 'smooth' });
    };
  }
  const qs = await get('/api/v1/quarantined');
  const quarantined = new Set(qs.map((q) => `${q.namespace}/${q.pod}`));
  table($('quarantine-table'), ['Since', 'Pod', 'Node', 'State', 'Reason', 'By', 'Original labels', ''],
    qs.map((q) => `<tr>
      <td>${q.at ? new Date(q.at).toLocaleString() : ''}</td><td>${esc(q.namespace)}/${esc(q.pod)}</td><td>${esc(q.node)}</td>
      <td>${q.freeze ? '<span class="bad">frozen</span>' : 'locked down'} <span class="ev">${esc(q.phase)}</span></td>
      <td>${esc(q.reason)}</td><td class="ev">${esc(q.by)}</td>
      <td class="ev">${Object.entries(q.originalLabels || {}).map(([k, v]) => `${esc(k)}=${esc(v)}`).join('<br>')}</td>
      <td>${q.freeze ? '' : `<button class="qbtn" data-ns="${esc(q.namespace)}" data-pod="${esc(q.pod)}" data-op="freeze">Freeze</button> `}<button class="qbtn" data-ns="${esc(q.namespace)}" data-pod="${esc(q.pod)}" data-op="release">Release</button></td></tr>`),
    'No pods in quarantine.');

  const vs = await get('/api/v1/violations?limit=300');
  table($('viol-table'), ['Time', 'Action', 'Kind', 'Workload / pod', 'Target', 'By', 'Profile', ''],
    vs.map((v) => `<tr>
      <td>${new Date(v.time).toLocaleTimeString()}</td><td>${pill(v.action)}</td><td>${esc(v.kind || 'exec')}</td>
      <td>${esc(v.namespace)}/${esc(v.pod)}<div class="ev">${esc(v.container)}</div></td>
      <td><code>${esc(v.path)}</code></td><td>${esc(v.comm)} <span class="ev">pid ${v.pid}</span></td>
      <td class="ev">${esc(v.profile)} (${esc(v.mode)})</td>
      <td>${v.pod && !quarantined.has(`${v.namespace}/${v.pod}`) ? `<button class="qbtn danger" data-ns="${esc(v.namespace)}" data-pod="${esc(v.pod)}" data-op="quarantine" data-reason="${esc(`${v.action} ${v.kind} ${v.path} by ${v.comm}`)}">Quarantine</button>` : ''}</td></tr>`),
    'No violations recorded.');

  for (const b of document.querySelectorAll('#attacks button.qbtn')) {
    b.onclick = async () => {
      const { ns, pod, op } = b.dataset;
      if (op !== 'release' && !confirmBlock(`${op}:${ns}/${pod}`, 'q-msg', `"${op}" again within 5s to ${op} ${ns}/${pod}`)) return;
      try {
        if (op === 'release') await post(`/api/v1/pods/${encodeURIComponent(ns)}/${encodeURIComponent(pod)}/release`);
        else await post(`/api/v1/pods/${encodeURIComponent(ns)}/${encodeURIComponent(pod)}/quarantine`, { freeze: op === 'freeze', reason: b.dataset.reason || 'manual' });
        $('q-msg').textContent = `${op}: ${ns}/${pod} done.`;
      } catch (e) { $('q-msg').textContent = e.message; }
      loadAttacks();
    };
  }
}

// ---- Clusters ----
async function loadClusters() {
  const cs = await get('/api/v1/clusters');
  table($('cluster-table'), ['Cluster', 'Last snapshot', 'Nodes (agent)', 'Workloads', 'Pods', 'Executed / loaded findings', 'Guarded', 'Violations', 'Most urgent'],
    cs.map((c) => {
      const s = c.summary, f = s.findings || {};
      return `<tr>
      <td><b>${esc(c.name)}</b></td>
      <td>${c.stale ? '<span class="bad">stale</span> ' : '<span class="ok">live</span> '}<span class="ev">${new Date(c.receivedAt).toLocaleTimeString()}</span></td>
      <td class="num">${s.nodes} (${s.nodesWithAgent})</td><td class="num">${s.workloads}</td><td class="num">${s.pods}</td>
      <td class="num">${f.executed || 0} / ${f.loaded || 0}</td><td class="num">${s.guarded || 0}</td><td class="num">${c.violations}</td>
      <td>${(c.top || []).slice(0, 3).map((x) => `${sev(x.severity)} ${esc(x.cve)} ${pill(x.status)} <span class="ev">${wlName(x.workload)}</span>`).join('<br>') || '<span class="ev">none</span>'}</td></tr>`;
    }),
    'No clusters.');
}

// ---- Nodes ----
async function loadNodes() {
  const ns = await get('/api/v1/nodes');
  table($('node-table'), ['Node', 'Kernel', 'Pods', 'Agent', 'Features', 'Last heartbeat'],
    ns.map((n) => `<tr>
      <td>${esc(n.name)}</td><td>${esc(n.kernel)}</td><td class="num">${n.pods}</td>
      <td>${n.agentOK ? '<span class="ok">live</span>' : '<span class="bad">missing</span>'}</td>
      <td>${n.agent ? Object.entries(n.agent.features || {}).filter(([, v]) => v).map(([k]) => esc(k)).join(', ') : ''}</td>
      <td>${n.agent ? new Date(n.agent.lastSeen).toLocaleTimeString() : '—'}</td></tr>`),
    'No nodes.');
}

// ---- Tabs and refresh ----
const loaders = { clusters: loadClusters, overview: loadOverview, risk: loadRisk, remediation: loadRemediation, workloads: loadWorkloads, cves: loadCVEs, policies: loadPolicies, attacks: loadAttacks, nodes: loadNodes };
let current = 'overview';

async function refresh() {
  try {
    await loaders[current]();
  } catch (e) {
    $('updated').textContent = `error: ${e.message}`;
  }
}

for (const b of $('tabs').querySelectorAll('button')) {
  b.onclick = () => {
    current = b.dataset.tab;
    for (const x of $('tabs').querySelectorAll('button')) x.classList.toggle('active', x === b);
    for (const s of document.querySelectorAll('.tab')) s.classList.toggle('active', s.id === current);
    refresh();
  };
}
let qTimer;
$('cve-q').oninput = () => { clearTimeout(qTimer); qTimer = setTimeout(loadCVEs, 250); };
$('rem-ns').oninput = () => { clearTimeout(qTimer); qTimer = setTimeout(loadRemediation, 250); };

refresh();
setInterval(refresh, REFRESH_MS);
