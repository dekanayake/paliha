#!/usr/bin/env python3
"""Compare what a workload declares with what Paliha learned about it.

Read-only. Never reads Secrets, and prints no environment values or command
arguments (they can hold passwords): only the Services they point to.
"""
import argparse
import json
import posixpath
import re
import subprocess
import sys

READ_ONLY = ("configMap", "secret", "projected", "downwardAPI")
METADATA = "169.254.169.254"
HOST = re.compile(r"(?<![\w.-])([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*)(?::(\d{1,5}))?(?![\w-])")


def declared_connects(containers, services, ns):
    """{ip:port: label} for Services named in env values, commands and args."""
    byname = {(s["metadata"]["namespace"], s["metadata"]["name"]): s["spec"] for s in services}
    out = {}
    for c in containers:
        for text in [e.get("value") or "" for e in c.get("env", [])] + c.get("command", []) + c.get("args", []):
            for host, port in HOST.findall(text):
                parts = host.split(".")
                if len(parts) > 2 and parts[2] != "svc":
                    continue  # an outside name such as api.example.com
                spec = byname.get((parts[1] if len(parts) > 1 else ns, parts[0]))
                # A bare word needs a port or a URL to count as an address.
                if not spec or not (port or len(parts) > 1 or "://" in text):
                    continue
                ip = spec.get("clusterIP")
                if ip in (None, "", "None"):
                    continue  # headless: pods are reached directly
                for p in spec.get("ports", []):
                    if not port or int(port) == p["port"]:
                        out[f"{ip}:{p['port']}"] = f"service {'.'.join(parts[:2])}"
    return out


def declared_writes(pod, containers):
    volumes = {v["name"]: v for v in pod.get("volumes", [])}
    out = {}
    for c in containers:
        for m in c.get("volumeMounts", []):
            v = volumes.get(m["name"], {})
            if m.get("readOnly") or any(k in v for k in READ_ONLY):
                continue
            path = m["mountPath"].rstrip("/") + "/"
            out[path] = f"RISK node path {v['hostPath']['path']}" if "hostPath" in v else "volume " + m["name"]
    return out


def declared_programs(containers):
    out = {}
    for c in containers:
        if c.get("command"):
            out[c["command"][0]] = "command"
        for key in ("livenessProbe", "readinessProbe", "startupProbe"):
            cmd = c.get(key, {}).get("exec", {}).get("command")
            if cmd:
                out[cmd[0]] = key
        for key, hook in c.get("lifecycle", {}).items():
            cmd = hook.get("exec", {}).get("command") if isinstance(hook, dict) else None
            if cmd:
                out[cmd[0]] = key
    return out


def show(title, declared, learned, matches):
    """matches(d, l): the learned entry l is covered by the declared entry d."""
    print(f"\n{title}")
    rows = []
    for d, why in sorted(declared.items()):
        hit = any(matches(d, l) for l in learned)
        rows.append(("both" if hit else "declared-only", d, why))
    for l in learned:
        if not any(matches(d, l) for d in declared):
            rows.append(("learned-only", l, "RISK cloud metadata" if l.startswith(METADATA + ":") else ""))
    for group, entry, why in rows:
        print(f"  {group:<14} {entry:<40} {why}".rstrip())
    if not rows:
        print("  none")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--context", required=True, help="kubectl context")
    ap.add_argument("namespace")
    ap.add_argument("workload", help="deployment/NAME, statefulset/NAME or daemonset/NAME")
    a = ap.parse_args()
    kind, _, name = a.workload.lower().partition("/")
    if kind not in ("deployment", "statefulset", "daemonset") or not name:
        ap.error("workload must be deployment/NAME, statefulset/NAME or daemonset/NAME")

    def get(*args):
        r = subprocess.run(["kubectl", "--context", a.context, "get", *args, "-o", "json"], capture_output=True, text=True)
        if r.returncode:
            sys.exit(r.stderr.strip())
        return json.loads(r.stdout)

    pod = get("-n", a.namespace, kind, name)["spec"]["template"]["spec"]
    profile = get("-n", a.namespace, "behaviorprofile", f"{kind}-{name}")["spec"]
    services = get("services", "-A")["items"]
    crons = get("-n", a.namespace, "cronjobs")["items"]
    containers = pod.get("initContainers", []) + pod["containers"]

    learning = profile.get("learning", {})
    print(f"{a.namespace}/{kind}-{name}: mode {profile['mode']}, learning since {learning.get('since', '?')}, "
          f"until {learning.get('until', 'now' if profile['mode'] == 'learn' else 'unknown')}")
    connects = declared_connects(containers, services, a.namespace)
    for s in services:
        if s["metadata"]["namespace"] == "kube-system" and s["metadata"].get("labels", {}).get("k8s-app") == "kube-dns":
            connects[f"{s['spec']['clusterIP']}:53"] = "cluster DNS"
    show("Connections", connects, profile.get("connect", []), lambda d, l: d == l)
    show("Write directories (a volume counts as seen when any directory in it was written)",
         declared_writes(pod, containers), profile.get("write", []), lambda d, l: l.startswith(d))
    show("Programs (matched by file name)", declared_programs(containers), profile.get("exec", []),
         lambda d, l: posixpath.basename(d) == posixpath.basename(l))
    print("\nCronJobs in this namespace (each has work that learning may miss)")
    for c in crons:
        print(f"  {c['metadata']['name']:<30} {c['spec']['schedule']}")
    if not crons:
        print("  none")
    if any(e.get("valueFrom") for c in containers for e in c.get("env", [])) or any(c.get("envFrom") for c in containers):
        print("\nNote: some environment values come from ConfigMaps or Secrets and were not read.")


if __name__ == "__main__":
    main()
