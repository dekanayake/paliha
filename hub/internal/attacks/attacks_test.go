package attacks

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"shield/hub/internal/cluster"
	"shield/hub/internal/store"
)

func TestTriggerAndTestCase(t *testing.T) {
	t0 := time.Now()
	reqs := []Request{
		{Time: t0, HTTP: true, Text: "GET / HTTP/1.1\r\nHost: x\r\n\r\n"},
		{Time: t0.Add(time.Second), HTTP: true, Text: "POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n!!evil"},
		{Time: t0.Add(5 * time.Second), HTTP: true, Text: "GET /later HTTP/1.1\r\n\r\n"},
	}
	v := store.Violation{Time: t0.Add(2 * time.Second), Kind: "exec", Path: "/usr/bin/id", Comm: "python", Action: "denied", Mode: "block"}
	tr := trigger(reqs, v.Time)
	if tr != 1 {
		t.Fatalf("trigger = %d, want 1", tr)
	}
	r := Record{Namespace: "demo", Name: "pod-exec-1", Spec: Spec{
		Workload: cluster.Workload{Namespace: "demo", Kind: "Deployment", Name: "pyyaml-rce"},
		Pod:      "pod", Container: "app", Image: "img:1", Ports: []int32{8080},
		Violation: v, Requests: reqs, Trigger: tr,
	}}
	z, err := TestCase(r)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		got[strings.TrimPrefix(f.Name, "pod-exec-1/")] = string(b)
	}
	for _, want := range []string{"case.env", "README.md", "attack/replay.py", "attack/exploit.sh", "attack/benign.sh", "attack/exploit.req", "attack/benign.req", "k8s/deployment.yaml", "k8s/service.yaml"} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing %s", want)
		}
	}
	if !strings.Contains(got["attack/exploit.req"], "!!evil") || !strings.HasPrefix(got["attack/benign.req"], "GET / ") {
		t.Errorf("wrong requests: exploit=%q benign=%q", got["attack/exploit.req"], got["attack/benign.req"])
	}
	if !strings.Contains(got["k8s/deployment.yaml"], "image: img:1") || !strings.Contains(got["case.env"], "EXPECT_VIOLATION_PATH='/usr/bin/id'") {
		t.Errorf("manifest/env: %s %s", got["k8s/deployment.yaml"], got["case.env"])
	}
}

func TestDNSName(t *testing.T) {
	if got := dnsName("Pod_Name/X"); got != "pod-name-x" {
		t.Fatal(got)
	}
}
