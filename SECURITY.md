# Security policy

## Reporting a vulnerability in Paliha

Please report security problems in Paliha itself (the agent, the hub, the
Helm charts) privately through GitHub: **Security → Report a vulnerability**
on this repository. Do not open a public issue.

Include what you found, how to reproduce it, and the impact. We will
acknowledge the report and keep you updated while it is fixed.

## Not vulnerabilities

The demo workloads in `demo/` and `poc/tests/cases/` are **deliberately
vulnerable** (old public CVEs such as Struts CVE-2017-5638, Shellshock,
PyYAML CVE-2017-18342, zlib CVE-2022-37434) and ship with exploits so the
shield can be tested. Run them only on disposable clusters that are not
reachable from the internet.

Known limits of eBPF enforcement (memory corruption inside a process, abuse
of allowed behaviour, code inside an allowed interpreter) are documented in
`hub/internal/knowledge/knowledge.json` (`limits`).
