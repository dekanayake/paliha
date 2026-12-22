#!/usr/bin/env bash
# Overhead benchmark: the same syscall-heavy workload in a pod, timed
#   off    agent removed from the node (no eBPF programs loaded)
#   learn  agent on, the pod's profile learning (observe hooks only)
#   block  agent on, profile in block mode (LSM allowlist checks on every
#          exec, connect and write-open)
# Workload per round: N_EXEC process starts, N_OPEN file opens, N_WRITE
# write-opens, N_CONN TCP connects to localhost. Median of ROUNDS rounds.
# Also reports the agent's own CPU time during the learn run (from /metrics).
#
# Temporarily removes the agent DaemonSet's pods (nodeSelector) for the
# "off" run and restores it after. Test clusters only.
set -uo pipefail
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-shield-test}"
kubectl() { command kubectl --context "$KUBE_CONTEXT" "$@"; }
NS=shield-bench ROUNDS="${ROUNDS:-5}"
N_EXEC="${N_EXEC:-300}" N_OPEN="${N_OPEN:-20000}" N_WRITE="${N_WRITE:-5000}" N_CONN="${N_CONN:-2000}"
IMAGE="${IMAGE:-shield-local/cve-2017-18342:1}"   # any image with python3
HP=$(( (RANDOM % 20000) + 20000 ))
PF=""; restore() { [[ -n "$PF" ]] && kill "$PF" 2>/dev/null
  kubectl -n shield-system patch ds shield-agent --type=json -p '[{"op":"remove","path":"/spec/template/spec/nodeSelector"}]' >/dev/null 2>&1
  kubectl delete ns "$NS" --wait=false >/dev/null 2>&1; }
trap restore EXIT

# A namespace left over from the last run must be gone first.
kubectl wait --for=delete "ns/$NS" --timeout=120s >/dev/null 2>&1
kubectl create ns "$NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
cat <<YAML | kubectl -n "$NS" apply -f - >/dev/null
apiVersion: apps/v1
kind: Deployment
metadata: {name: bench, labels: {app: bench}}
spec:
  replicas: 1
  selector: {matchLabels: {app: bench}}
  template:
    metadata: {labels: {app: bench}}
    spec:
      containers:
        - name: bench
          image: $IMAGE
          imagePullPolicy: IfNotPresent
          command: [sleep, infinity]
          resources: {requests: {cpu: "1"}, limits: {cpu: "1"}}
YAML
kubectl -n "$NS" rollout status deploy/bench --timeout=120s >/dev/null || exit 1
POD=$(kubectl -n "$NS" get pod -l app=bench -o jsonpath='{.items[0].metadata.name}')

read -r -d '' WORK <<PY
import socket, subprocess, threading, time, statistics, json
def timed(f):
    t = time.perf_counter(); f(); return time.perf_counter() - t
def ex():
    for _ in range($N_EXEC): subprocess.run(["/bin/true"])
def op():
    for _ in range($N_OPEN): open("/etc/hostname").close()
def wr():
    for i in range($N_WRITE):
        with open(f"/tmp/bench{i % 8}", "w") as f: f.write("x")
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(512)
port = srv.getsockname()[1]
def accept():
    while True:
        c, _ = srv.accept(); c.close()
threading.Thread(target=accept, daemon=True).start()
def co():
    for _ in range($N_CONN):
        s = socket.create_connection(("127.0.0.1", port)); s.close()
res = {k: [] for k in ("exec", "open", "write", "connect")}
for _ in range($ROUNDS):
    res["exec"].append(timed(ex)); res["open"].append(timed(op))
    res["write"].append(timed(wr)); res["connect"].append(timed(co))
print(json.dumps({k: statistics.median(v) for k, v in res.items()}))
PY
run() { kubectl -n "$NS" exec "$POD" -- python3 -c "$WORK"; }
agent_cpu() { curl -s "http://127.0.0.1:$HP/metrics" | awk '/^process_cpu_seconds_total/ {print $2}'; }
mode() { kubectl -n "$NS" get behaviorprofile deployment-bench >/dev/null 2>&1 &&
  kubectl -n "$NS" patch behaviorprofile deployment-bench --type=merge -p "{\"spec\":{\"mode\":\"$1\"}}" >/dev/null; }

echo ">> off: removing the agent from the node"
kubectl -n shield-system patch ds shield-agent -p '{"spec":{"template":{"spec":{"nodeSelector":{"shield-bench":"off"}}}}}' >/dev/null
kubectl -n shield-system wait --for=delete pod -l app.kubernetes.io/name=shield-agent --timeout=120s >/dev/null
OFF=$(run); echo "   $OFF"

echo ">> learn: agent back"
kubectl -n shield-system patch ds shield-agent --type=json -p '[{"op":"remove","path":"/spec/template/spec/nodeSelector"}]' >/dev/null
kubectl -n shield-system rollout status ds/shield-agent --timeout=120s >/dev/null; sleep 5
# The agent on the bench pod's own node: the others see none of its work.
NODE=$(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.spec.nodeName}')
AGENT=$(kubectl -n shield-system get pod -l app.kubernetes.io/name=shield-agent \
  --field-selector "spec.nodeName=$NODE" -o jsonpath='{.items[0].metadata.name}')
kubectl -n shield-system port-forward "pod/$AGENT" "$HP:9090" >/dev/null 2>&1 & PF=$!; sleep 3
for _ in $(seq 1 20); do kubectl -n "$NS" get behaviorprofile deployment-bench >/dev/null 2>&1 && break; sleep 2; done
mode learn
c0=$(agent_cpu); t0=$(date +%s)
LEARN=$(run); echo "   $LEARN"
c1=$(agent_cpu); t1=$(date +%s)

echo ">> block: waiting for the profile to learn the workload, then block"
sleep 30; mode block; sleep 6
BLOCK=$(run); echo "   $BLOCK"
mode learn
V=$(kubectl -n shield-system logs "$AGENT" | grep '"event":"violation"' | grep -c '"namespace":"shield-bench"' || true)

python3 -I - "$OFF" "$LEARN" "$BLOCK" "$c0" "$c1" "$t0" "$t1" "$V" <<'PY'
import json, sys
off, learn, block = (json.loads(a) for a in sys.argv[1:4])
c0, c1, t0, t1, v = float(sys.argv[4] or 0), float(sys.argv[5] or 0), int(sys.argv[6]), int(sys.argv[7]), sys.argv[8]
print("\n| workload (median) | off | learn | block | learn overhead | block overhead |")
print("|---|---|---|---|---|---|")
for k in ("exec", "open", "write", "connect"):
    print(f"| {k} | {off[k]:.3f}s | {learn[k]:.3f}s | {block[k]:.3f}s | {100*(learn[k]/off[k]-1):+.1f}% | {100*(block[k]/off[k]-1):+.1f}% |")
tot = lambda d: sum(d.values())
print(f"| **total** | {tot(off):.3f}s | {tot(learn):.3f}s | {tot(block):.3f}s | {100*(tot(learn)/tot(off)-1):+.1f}% | {100*(tot(block)/tot(off)-1):+.1f}% |")
print(f"\nagent CPU during the learn run: {c1-c0:.2f}s over {t1-t0}s wall = {100*(c1-c0)/max(t1-t0,1):.1f}% of one core")
print(f"violations from the bench pod in block mode: {v} (expected 0)")
PY
