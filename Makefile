KIND_CLUSTER ?= shield-test
KUBE_CONTEXT ?= kind-$(KIND_CLUSTER)
NAMESPACE    ?= shield-system
HELM         := helm --kube-context $(KUBE_CONTEXT)
KUBECTL      := kubectl --context $(KUBE_CONTEXT)

# Multi-arch: REGISTRY must be one you can push to, e.g. ghcr.io/<you>
REGISTRY  ?=
TAG       ?= dev
PLATFORMS ?= linux/amd64,linux/arm64

.PHONY: test images images-arm64 images-multiarch load deploy verify dashboard trivy demo gcp-up gcp-kubeconfig gcp-deploy gcp-down gcp-acme-shop gcp-triage-check gcp-dashboard gcp-boutique boutique

test:              ## unit tests (any OS)
	cd agent && go test ./internal/podmap/... ./internal/policy/... ./internal/recorder/... ./internal/metrics/... ./internal/funcprobe/... ./internal/loadprobe/... ./internal/enforce/...
	cd hub && go test ./...

images:            ## build agent (eBPF) and hub images
	docker build -t shield-agent:dev agent
	docker build -t shield-hub:dev hub

images-arm64:      ## ARM64 images loaded into local Docker (to inspect; this Mac's kind is x86)
	docker buildx build --platform linux/arm64 -t shield-agent:$(TAG)-arm64 --load agent
	docker buildx build --platform linux/arm64 -t shield-hub:$(TAG)-arm64 --load hub

images-multiarch:  ## amd64 + arm64 images, pushed to $(REGISTRY) (multi-arch needs a registry)
	@test -n "$(REGISTRY)" || { echo "set REGISTRY=ghcr.io/<you> (or docker.io/<you>)"; exit 1; }
	docker buildx build --platform $(PLATFORMS) -t $(REGISTRY)/shield-agent:$(TAG) --push agent
	docker buildx build --platform $(PLATFORMS) -t $(REGISTRY)/shield-hub:$(TAG) --push hub

load: images       ## copy images into the kind node
	kind load docker-image shield-agent:dev shield-hub:dev --name $(KIND_CLUSTER)

# trivy.command=rootfs: scan jobs run inside a copy of the workload's own
# image (already on the node), so locally built images (kind load) are
# scanned too; that needs root in the scan container to read every file.
trivy:             ## Trivy Operator, scanning only the demo namespaces
	helm repo add aqua https://aquasecurity.github.io/helm-charts/ >/dev/null 2>&1 || true
	$(HELM) upgrade --install trivy-operator aqua/trivy-operator --version 0.38.1 \
	  -n trivy-system --create-namespace \
	  --set targetNamespaces='demo-struts\,demo-shellshock\,demo-pyyaml\,demo-zlib\,acme-shop\,boutique' \
	  --set operator.scanJobsConcurrentLimit=1 \
	  --set operator.configAuditScannerEnabled=false --set operator.rbacAssessmentScannerEnabled=false \
	  --set operator.infraAssessmentScannerEnabled=false --set operator.clusterComplianceEnabled=false \
	  --set operator.exposedSecretScannerEnabled=false \
	  --set trivy.command=rootfs \
	  --set trivyOperator.scanJobPodTemplateContainerSecurityContext.runAsUser=0

demo:              ## vulnerable demo workloads from the Phase A cases
	for c in CVE-2017-5638:demo-struts CVE-2014-6271:demo-shellshock CVE-2017-18342:demo-pyyaml CVE-2022-37434:demo-zlib; do \
	  d=$${c%%:*}; ns=$${c##*:}; \
	  $(KUBECTL) create ns $$ns --dry-run=client -o yaml | $(KUBECTL) apply -f -; \
	  $(KUBECTL) -n $$ns apply -f poc/tests/cases/$$d/k8s/; \
	done

deploy: load       ## CRDs (helm never upgrades them), hub (agents post to it), then agents
	$(KUBECTL) apply --server-side -f deploy/helm/shield-hub/crds/
	$(HELM) upgrade --install shield-hub deploy/helm/shield-hub -n $(NAMESPACE) --create-namespace
	$(HELM) upgrade --install shield-agent deploy/helm/shield-agent -n $(NAMESPACE)
	$(KUBECTL) -n $(NAMESPACE) rollout restart deploy/shield-hub ds/shield-agent
	$(KUBECTL) -n $(NAMESPACE) rollout status deploy/shield-hub --timeout=180s
	$(KUBECTL) -n $(NAMESPACE) rollout status ds/shield-agent --timeout=180s

verify:            ## Phase 0-3 exit gates
	KUBE_CONTEXT=$(KUBE_CONTEXT) agent/scripts/verify-phase0.sh $(NAMESPACE)
	KUBE_CONTEXT=$(KUBE_CONTEXT) agent/scripts/verify-phase1.sh
	KUBE_CONTEXT=$(KUBE_CONTEXT) agent/scripts/verify-phase1-funcs.sh
	KUBE_CONTEXT=$(KUBE_CONTEXT) agent/scripts/verify-phase2.sh
	KUBE_CONTEXT=$(KUBE_CONTEXT) agent/scripts/verify-phase3.sh

verify-phase4:     ## Phase 4 gates: Postgres restore, SSO + roles, multi-cluster (run multicluster first)
	KUBE_CONTEXT=$(KUBE_CONTEXT) agent/scripts/verify-phase4-store.sh
	KUBE_CONTEXT=$(KUBE_CONTEXT) agent/scripts/verify-phase4-sso.sh
	agent/scripts/verify-phase4-multicluster.sh

acme-shop:         ## end-to-end demo: deploy, protect, attack, remediate (demo/acme-shop/run.sh all)
	KUBE_CONTEXT=$(KUBE_CONTEXT) demo/acme-shop/run.sh all

verify-phase5:     ## Batch 5 gate: decoy files, quarantine, freeze, auto-quarantine
	KUBE_CONTEXT=$(KUBE_CONTEXT) agent/scripts/verify-phase5.sh

guard-all:         ## Phase B: every PoC case through verify_guard.sh (learn, block, exploit)
	bash poc/tests/harness/run_all.sh guard

multicluster:      ## kind shield-test = central hub, kind shield-member = member (mTLS)
	deploy/scripts/multicluster-demo.sh

sign:              ## push to a local registry, cosign sign + verify (no public transparency log)
	deploy/scripts/sign-images.sh

bench:             ## overhead benchmark: agent off / learn / block
	KUBE_CONTEXT=$(KUBE_CONTEXT) agent/scripts/bench-overhead.sh

dashboard:         ## open the dashboard on http://localhost:8080
	$(KUBECTL) -n $(NAMESPACE) port-forward svc/shield-hub 8080:8080

# --- GCP test cluster (deploy/terraform/gcp): 2 x e2-medium running k3s -----
GCP_TF  := terraform -chdir=deploy/terraform/gcp
GCP_CTX := shield-gcp
GCP_KC  := $(HOME)/.kube/shield-gcp.yaml

gcp-up:            ## create the 2 GCP VMs (needs deploy/terraform/gcp/terraform.tfvars)
	$(GCP_TF) init -upgrade
	$(GCP_TF) apply
	deploy/terraform/gcp/kubeconfig.sh

gcp-kubeconfig:    ## refresh ~/.kube/shield-gcp.yaml (after a VM stop/start)
	deploy/terraform/gcp/kubeconfig.sh

# AI reviewer + triage: on when ANTHROPIC_API_KEY is set in your shell; the
# key goes into a Secret through stdin (never on a command line).
GCP_AI = $(if $(ANTHROPIC_API_KEY),--set reviewer.enabled=true --set triage.auto=$(TRIAGE_AUTO),)
TRIAGE_AUTO ?= false
GCP_ENV := KUBECONFIG=$(HOME)/.kube/config:$(GCP_KC) KUBE_CONTEXT=$(GCP_CTX)

gcp-deploy: images ## CRDs, hub and agents on the GCP cluster (images copied over SSH); AI on if ANTHROPIC_API_KEY is set
	deploy/terraform/gcp/load-images.sh shield-agent:dev shield-hub:dev
	kubectl --kubeconfig $(GCP_KC) --context $(GCP_CTX) apply --server-side -f deploy/helm/shield-hub/crds/
	kubectl --kubeconfig $(GCP_KC) --context $(GCP_CTX) create namespace $(NAMESPACE) --dry-run=client -o yaml | kubectl --kubeconfig $(GCP_KC) --context $(GCP_CTX) apply -f -
	@if [ -n "$$ANTHROPIC_API_KEY" ]; then \
	  printf '%s' "$$ANTHROPIC_API_KEY" | kubectl --kubeconfig $(GCP_KC) --context $(GCP_CTX) -n $(NAMESPACE) create secret generic shield-hub-anthropic \
	    --from-file=apiKey=/dev/stdin --dry-run=client -o yaml | kubectl --kubeconfig $(GCP_KC) --context $(GCP_CTX) apply -f - >/dev/null; \
	  echo ">> AI reviewer and triage enabled (auto triage: $(TRIAGE_AUTO))"; \
	else echo ">> ANTHROPIC_API_KEY not set: AI reviewer and triage stay off"; fi
	helm --kubeconfig $(GCP_KC) --kube-context $(GCP_CTX) upgrade --install shield-hub deploy/helm/shield-hub -n $(NAMESPACE) --create-namespace $(GCP_AI)
	helm --kubeconfig $(GCP_KC) --kube-context $(GCP_CTX) upgrade --install shield-agent deploy/helm/shield-agent -n $(NAMESPACE) -f deploy/helm/shield-agent/values-k3s.yaml
	kubectl --kubeconfig $(GCP_KC) --context $(GCP_CTX) -n $(NAMESPACE) rollout restart deploy/shield-hub ds/shield-agent
	kubectl --kubeconfig $(GCP_KC) --context $(GCP_CTX) -n $(NAMESPACE) rollout status deploy/shield-hub --timeout=180s
	kubectl --kubeconfig $(GCP_KC) --context $(GCP_CTX) -n $(NAMESPACE) rollout status ds/shield-agent --timeout=180s

gcp-acme-shop:     ## ACME shop demo on GCP: deploy, learn, protect, attack, remediate, verify (build images first: demo/acme-shop/build.sh)
	$(GCP_ENV) LOAD_IMAGES=deploy/terraform/gcp/load-images.sh demo/acme-shop/run.sh $(or $(STAGE),all)

# Online Boutique (Google's 11-service demo, normal behaviour): tests profile
# learning across many languages and the false-positive rate in block mode.
BOUTIQUE_VERSION ?= v0.10.7
BOUTIQUE_URL := https://raw.githubusercontent.com/GoogleCloudPlatform/microservices-demo/$(BOUTIQUE_VERSION)/release/kubernetes-manifests.yaml
define deploy_boutique
	$(1) create namespace boutique --dry-run=client -o yaml | $(1) apply -f -
	$(1) -n boutique apply -f $(BOUTIQUE_URL)
	$(1) -n boutique delete service frontend-external --ignore-not-found  # no public LoadBalancer; use port-forward
	$(1) -n boutique wait --for=condition=available deploy --all --timeout=600s
	@echo ">> Online Boutique running: $(1) -n boutique port-forward svc/frontend 8081:80  ->  http://localhost:8081"
endef

boutique:          ## Online Boutique (11 services, built-in load generator) in namespace boutique, local cluster
	$(call deploy_boutique,$(KUBECTL))

gcp-boutique:      ## Online Boutique on the GCP cluster
	$(call deploy_boutique,kubectl --kubeconfig $(GCP_KC) --context $(GCP_CTX))

gcp-triage-check:  ## after `make gcp-acme-shop STAGE=attack`: AI triage of catalog, invoices, orders vs. what happened
	$(GCP_ENV) demo/acme-shop/triage-check.sh

gcp-dashboard:     ## dashboard of the GCP cluster on http://localhost:8080
	kubectl --kubeconfig $(GCP_KC) --context $(GCP_CTX) -n $(NAMESPACE) port-forward svc/shield-hub 8080:8080

gcp-down:          ## DELETE the GCP VMs, disks and network (stops all charges)
	$(GCP_TF) destroy
