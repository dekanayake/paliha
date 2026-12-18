# Test-case schema

Each CVE becomes one directory under `tests/cases/<CVE-ID>/` that reproduces the
vulnerability **on Kubernetes** and runs a **real attack** against it. Each test is
**independent** — it only proves the vulnerability is real and exploitable. (No guard,
no guard layers.)

## A test case proves two things
| | exploit input | benign input |
|---|---|---|
| deploy vulnerable service | must HARM (proves the CVE is real) | must WORK (service healthy) |

The test PASSES when the exploit lands **and** benign traffic still works.

## Files per case
```
tests/cases/<CVE-ID>/
  case.env            # machine-readable params the harness reads
  testcase.yaml       # human description: CVE, image, mechanism, oracle
  k8s/deployment.yaml # the vulnerable service as a k8s Deployment
  k8s/service.yaml    # ClusterIP the harness port-forwards to
  attack/exploit.sh   # fires the real attack against the target URL
  attack/benign.sh    # a legitimate request that must keep working
  README.md           # repro steps + what "harm" looks like
```

## case.env keys
- `CASE` — CVE id
- `IMAGE` — vulnerable container image (pinned version)
- `PORT` — container port the service listens on
- `EXPLOIT_OK_REGEX` — if the exploit response matches this, the attack SUCCEEDED
- `BENIGN_OK_REGEX` — benign response must match this (service is healthy)

## The oracle (how "harm" is detected)
Depends on the bug: command output / injected marker in the response (injection,
deserialization); process crash or pod restart (memory corruption); request latency
or CPU over a ceiling (DoS); a protected resource returning 200 without auth (authz).

## Running
```
tests/harness/verify_attack.sh tests/cases/CVE-2017-5638
```
Exit 0 = the attack lands and benign works. The harness deploys to the current
kube-context (a local `kind` cluster is fine), runs both inputs, prints a verdict,
and tears the deployment down.
