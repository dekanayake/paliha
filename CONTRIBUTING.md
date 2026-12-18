# Contributing to Paliha

Thanks for helping. The most useful contributions right now:

1. **Run it on a real cluster** and report what happens: kernel version,
   distribution, Kubernetes flavour, whether the BPF LSM was available, what
   worked and what broke. Open an issue with the `make verify` output.
2. **Test the AI triage** against real or replayed attacks: did the
   criticality and next actions match what happened?
   (`demo/acme-shop/triage-check.sh`)
3. **Improve the knowledge base** (`hub/internal/knowledge/knowledge.json`):
   new capabilities, limits, actions or rating rules. Keep ids stable; the
   hub's tests check every reference.
4. **New eBPF hooks** from the knowledge base's `not-built` list (listening
   ports, credential-file reads, fileless execution, ...).

## Development

```sh
make test                         # agent + hub unit tests (any OS)
cd hub && go vet ./... && go test ./...
```

eBPF programs build inside the agent's Docker image (`make images`). The
phase gates (`make verify`) need a cluster with the BPF LSM.

## Pull requests

- One change per PR, with tests where it can be tested.
- `gofmt` and `go vet` clean.
- Say how you tested it (unit tests, kind, real cluster, which kernel).
- eBPF C changes: keep the `(GPL-2.0-only OR BSD-2-Clause)` header.
- Do not commit secrets, kubeconfigs, Terraform state or captured traffic
  from real systems.

By contributing you agree that your contribution is licensed under the
project's license (Apache-2.0; eBPF programs GPL-2.0-only OR BSD-2-Clause).
