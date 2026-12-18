IMAGE        ?= shield-agent:dev
KIND_CLUSTER ?= shield-test
NAMESPACE    ?= shield-system
KUBE_CONTEXT ?= kind-$(KIND_CLUSTER)
KUBECTL      := kubectl --context $(KUBE_CONTEXT)
CHART        := ../deploy/helm/shield-agent

.PHONY: test image kind-load deploy undeploy verify

test:            ## unit tests that run on any OS
	go test ./internal/podmap/...

image:           ## build eBPF objects + agent image
	docker build -t $(IMAGE) .

kind-load: image ## copy the image into the kind nodes
	kind load docker-image $(IMAGE) --name $(KIND_CLUSTER)

deploy: kind-load
	helm --kube-context $(KUBE_CONTEXT) upgrade --install shield-agent $(CHART) -n $(NAMESPACE) --create-namespace \
	  --set image.repository=$(firstword $(subst :, ,$(IMAGE))) \
	  --set image.tag=$(lastword $(subst :, ,$(IMAGE)))
	$(KUBECTL) -n $(NAMESPACE) rollout status ds/shield-agent --timeout=120s

undeploy:
	helm --kube-context $(KUBE_CONTEXT) uninstall shield-agent -n $(NAMESPACE)

verify:          ## Phase 0 exit gate: exec events tagged with pod names
	KUBE_CONTEXT=$(KUBE_CONTEXT) ./scripts/verify-phase0.sh $(NAMESPACE)
