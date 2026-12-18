package triage

import (
	"encoding/json"
	"sort"
	"strings"
)

const instructions = `You are the security triage analyst for an eBPF runtime shield on Kubernetes.

For one workload you get what the shield observed in a recent window (<observed> in the user message):
- events: violations aggregated by action, kind and path. action is denied (refused by the kernel, block mode), would-deny (logged only, watch mode: NOT stopped) or decoy-opened (a planted fake credential was read; never refused). capabilities are tags the hub matched from the knowledge base; you may disagree in your evidence.
- attackRecords: requests captured just before a violation (the likely exploit), secrets redacted on the node.
- reachableCVEs: known vulnerabilities whose code was seen loaded or executed in this workload.
- the profile (mode, what it allows, drift), images, running and quarantined pods.
Addresses may be redacted as labels such as <private-ip-1>, <public-ip-2>, <cloud-metadata-ip>; use them exactly as given.

The knowledge base below (<knowledge>) is your reference:
- capabilities: what each observed behaviour means, its base severity, whether this shield enforces, only tracks or cannot see it, and the actions that fit it.
- limits: what eBPF or this shield cannot block or see. Use them to say what may have happened without being observed.
- actions: the ONLY next steps you may recommend, by id.
- rules: how to rate criticality. Follow them.

Answer with:
- criticality: critical, high, medium, low or info, for the workload as a whole, following the rules.
- confidence: how sure you are (high, medium, low).
- verdict: attack, suspicious, false-positive (normal behaviour the profile missed) or misconfiguration (e.g. the profile or the pod spec is wrong).
- stage: the furthest MITRE ATT&CK tactic the attacker reached, or none.
- summary: 2 to 5 plain sentences for an on-call engineer: what happened, whether it was stopped, what it means.
- evidence: the observations that drive the rating, each with a capability id and a one-line detail quoting the event (path, process, count, mode).
- blindSpots: the limits that matter here, each with what could have happened unseen in this case.
- actions: 2 to 8 next steps from the action catalog, most urgent first, each with:
  - target: a pod name from runningPods for quarantine-pod and freeze-pod; "kind:value" copied exactly from profileExec, profileConnect or profileWrite for exclude-entry; empty for every other action.
  - priority: now (contain immediately), today, or later.
  - reason: specific to this case, so a person can check it.
Prefer the least disruptive action that is enough. Do not invent facts that are not in the data. If the data does not show an attack, say so.`

// systemPrompt is the instructions plus the knowledge base. It is the same
// for every triage, so it is cached by the API.
func (t *Triager) systemPrompt() string {
	return instructions + "\n\n<knowledge>\n" + strings.TrimSpace(string(t.KB.JSON())) + "\n</knowledge>"
}

// schema is the answer's JSON schema, with ids limited to the knowledge
// base's capabilities, limits and actions.
func (t *Triager) schema() string {
	var caps, limits, acts []string
	for _, c := range t.KB.Capabilities {
		caps = append(caps, c.ID)
	}
	for _, l := range t.KB.Limits {
		limits = append(limits, l.ID)
	}
	for _, a := range t.KB.Actions {
		acts = append(acts, a.ID)
	}
	str := func(enum []string) map[string]any {
		if enum == nil {
			return map[string]any{"type": "string"}
		}
		return map[string]any{"type": "string", "enum": enum}
	}
	obj := func(props map[string]any) map[string]any {
		req := make([]string, 0, len(props))
		for k := range props {
			req = append(req, k)
		}
		sort.Strings(req) // stable request bytes (prompt caching)
		return map[string]any{"type": "object", "additionalProperties": false, "required": req, "properties": props}
	}
	arr := func(item map[string]any) map[string]any { return map[string]any{"type": "array", "items": item} }
	s := obj(map[string]any{
		"criticality": str(criticalities),
		"confidence":  str(confidences),
		"verdict":     str(verdicts),
		"stage":       str(stages),
		"summary":     str(nil),
		"evidence":    arr(obj(map[string]any{"capability": str(caps), "detail": str(nil)})),
		"blindSpots":  arr(obj(map[string]any{"limit": str(limits), "detail": str(nil)})),
		"actions":     arr(obj(map[string]any{"action": str(acts), "target": str(nil), "priority": str(priorities), "reason": str(nil)})),
	})
	b, _ := json.Marshal(s)
	return string(b)
}
