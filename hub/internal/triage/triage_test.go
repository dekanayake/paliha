package triage

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"shield/hub/internal/cluster"
	"shield/hub/internal/knowledge"
	"shield/hub/internal/llm"
)

func fake(t *testing.T, answer string) (*httptest.Server, *[]string) {
	t.Helper()
	var reqs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		reqs = append(reqs, string(b))
		text, _ := json.Marshal(answer)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5",
			"content":[{"type":"text","text":`+string(text)+`}],"stop_reason":"end_turn","stop_sequence":null,
			"usage":{"input_tokens":9000,"output_tokens":800,"cache_read_input_tokens":7000}}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &reqs
}

func triager(t *testing.T, url string) *Triager {
	kb, err := knowledge.Load("")
	if err != nil {
		t.Fatal(err)
	}
	return &Triager{LLM: &llm.Client{API: anthropic.NewClient(option.WithAPIKey("x"), option.WithBaseURL(url), option.WithMaxRetries(0)),
		Model: "claude-opus-5-5", Effort: "high"}, KB: kb, RedactIPs: true, Timeout: 10 * time.Second}
}

func input() Input {
	now := time.Now()
	return Input{
		Namespace: "shop", Name: "deployment-orders", Workload: cluster.Workload{Namespace: "shop", Kind: "Deployment", Name: "orders"},
		Mode: "watch", Pods: []string{"orders-abc", "orders-def"}, Quarantined: []string{"orders-old"},
		Exec: []string{"/usr/bin/python3", "/bin/sh"}, Connect: []string{"10.96.0.20:5432"}, Write: []string{"/tmp/"},
		Events: []Event{
			{Action: "would-deny", Kind: "exec", Path: "/usr/bin/id", Comm: "python3", Count: 2, First: now, Last: now, Pods: []string{"orders-abc"}, Capabilities: []string{"exec-recon"}},
			{Action: "would-deny", Kind: "connect", Path: "169.254.169.254:80", Comm: "python3", Count: 1, First: now, Last: now, Pods: []string{"orders-abc"}, Capabilities: []string{"connect-metadata"}},
		},
		Attacks: []Attack{{Time: now, Pod: "orders-abc", Violation: "would-deny exec /usr/bin/id by python3", Trigger: "POST /parse HTTP/1.1"}},
		CVEs:    []CVE{{ID: "CVE-2017-18342", Severity: "CRITICAL", Package: "PyYAML", Status: "executed"}},
	}
}

func wait(t *testing.T, tr *Triager, id string) Triage {
	t.Helper()
	for i := 0; i < 300; i++ {
		for _, v := range tr.List("", "") {
			if v.ID == id && v.Status != "running" {
				return v
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("triage did not finish")
	return Triage{}
}

func TestTriageEndToEnd(t *testing.T) {
	ans := `{"criticality":"critical","confidence":"high","verdict":"attack","stage":"credential-access",
	"summary":"PyYAML exploit ran id and reached <cloud-metadata-ip>; watch mode did not stop it.",
	"evidence":[{"capability":"exec-recon","detail":"would-deny /usr/bin/id by python3 x2"},
	            {"capability":"connect-metadata","detail":"<cloud-metadata-ip>:80"},
	            {"capability":"made-up","detail":"x"}],
	"blindSpots":[{"limit":"in-process-code","detail":"python code may read files"},{"limit":"nope","detail":"x"}],
	"actions":[
	 {"action":"freeze-pod","target":"orders-abc","priority":"now","reason":"active attacker"},
	 {"action":"quarantine-pod","target":"orders-old","priority":"now","reason":"x"},
	 {"action":"quarantine-pod","target":"someone-else","priority":"now","reason":"x"},
	 {"action":"set-mode-block","target":"","priority":"today","reason":"stop it next time"},
	 {"action":"set-mode-watch","target":"","priority":"today","reason":"x"},
	 {"action":"exclude-entry","target":"exec:/bin/sh","priority":"today","reason":"learned during attack"},
	 {"action":"exclude-entry","target":"exec:/usr/bin/curl","priority":"today","reason":"x"},
	 {"action":"capture-on","target":"","priority":"today","reason":"record the next one"},
	 {"action":"rotate-credentials","target":"","priority":"now","reason":"metadata reached"},
	 {"action":"rm-rf","target":"","priority":"now","reason":"x"}]}`
	srv, reqs := fake(t, ans)
	tr := triager(t, srv.URL)
	started, err := tr.Start(input(), "oncall@example.com", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := wait(t, tr, started.ID)
	if got.Status != "done" || got.Criticality != "critical" || got.Verdict != "attack" || got.Stage != "credential-access" {
		t.Fatalf("%+v", got)
	}
	if got.Events != 3 || got.Knowledge == "" || got.Tokens != [3]int64{9000, 800, 7000} {
		t.Errorf("events %d knowledge %q tokens %v", got.Events, got.Knowledge, got.Tokens)
	}

	// Request: knowledge in a cached system prompt, schema enums from it, IPs redacted.
	req := (*reqs)[0]
	var sent struct {
		System []struct {
			Text         string          `json:"text"`
			CacheControl json.RawMessage `json:"cache_control"`
		} `json:"system"`
		Messages []struct {
			Content []struct{ Text string } `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(req), &sent); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sent.System[0].Text, `"id": "exec-shell"`) || !strings.Contains(sent.System[0].Text, "<knowledge>") || len(sent.System[0].CacheControl) == 0 {
		t.Error("system prompt lacks the knowledge base or cache_control")
	}
	user := sent.Messages[0].Content[0].Text
	if strings.Contains(user, "169.254.169.254") || strings.Contains(user, "10.96.0.20") || !strings.Contains(user, "<cloud-metadata-ip>:80") {
		t.Errorf("redaction: %s", user)
	}
	if !strings.Contains(req, `"connect-shell-port"`) || !strings.Contains(req, `"freeze-pod"`) {
		t.Error("schema enums not built from the knowledge base")
	}

	if !strings.Contains(got.Summary, "169.254.169.254") || got.Evidence[1].Detail != "169.254.169.254:80" {
		t.Errorf("labels not restored: %q", got.Summary)
	}
	if len(got.Evidence) != 2 || got.Evidence[0].Title == "" || len(got.BlindSpots) != 1 {
		t.Errorf("unknown ids should be dropped: %+v %+v", got.Evidence, got.BlindSpots)
	}

	status := map[string]string{}
	for _, s := range got.Steps {
		status[s.Action+" "+s.Target] = s.Status
	}
	want := map[string]string{
		"freeze-pod orders-abc":            StPending,
		"quarantine-pod orders-old":        StInvalid, // already quarantined
		"quarantine-pod someone-else":      StInvalid, // not this workload
		"set-mode-block ":                  StPending,
		"set-mode-watch ":                  StInvalid, // already watch
		"exclude-entry exec:/bin/sh":       StPending,
		"exclude-entry exec:/usr/bin/curl": StInvalid,
		"capture-on ":                      StPending,
		"rotate-credentials ":              StTodo,
	}
	for k, v := range want {
		if status[k] != v {
			t.Errorf("%q: %q, want %q", k, status[k], v)
		}
	}
	if len(got.Steps) != len(want) {
		t.Errorf("%d steps, want %d (unknown action dropped)", len(got.Steps), len(want))
	}

	// Decisions.
	id := func(action string) int {
		for _, s := range got.Steps {
			if s.Action == action {
				return s.ID
			}
		}
		return -1
	}
	applied := []string{}
	apply := func(_ Triage, s Step) error { applied = append(applied, s.Hub+" "+s.Target); return nil }
	if s, err := tr.Decide(got.ID, id("freeze-pod"), "apply", "", "oncall", time.Now(), apply); err != nil || s.Status != StApplied {
		t.Errorf("apply: %+v %v", s, err)
	}
	if _, err := tr.Decide(got.ID, id("rotate-credentials"), "apply", "", "oncall", time.Now(), apply); err == nil {
		t.Error("a to-do cannot be applied")
	}
	if s, err := tr.Decide(got.ID, id("rotate-credentials"), "done", "rotated", "oncall", time.Now(), apply); err != nil || s.Status != StDone || s.Note != "rotated" {
		t.Errorf("done: %+v %v", s, err)
	}
	if len(applied) != 1 || applied[0] != "freeze orders-abc" {
		t.Errorf("applied %v", applied)
	}
}

func TestBlockWhileLearningIsInvalid(t *testing.T) {
	srv, _ := fake(t, "")
	tr := triager(t, srv.URL)
	in := input()
	in.Mode = "learn"
	var a answer
	_ = json.Unmarshal([]byte(`{"actions":[{"action":"set-mode-block","target":"","priority":"now","reason":"x"}]}`), &a)
	_, _, steps := tr.validate(in, a)
	if len(steps) != 1 || steps[0].Status != StInvalid {
		t.Errorf("%+v", steps)
	}
}

func TestAutoStartLimits(t *testing.T) {
	srv, reqs := fake(t, `{"criticality":"low","confidence":"low","verdict":"suspicious","stage":"none","summary":"s","evidence":[],"blindSpots":[],"actions":[]}`)
	tr := triager(t, srv.URL)
	tr.Auto, tr.Cooldown, tr.MaxAutoPerHour = true, 15*time.Minute, 2
	now := time.Now()
	build := func() (Input, bool) { return input(), true }
	if !tr.AutoStart("shop", "deployment-orders", now, build) {
		t.Fatal("first auto triage should start")
	}
	wait(t, tr, tr.List("", "")[0].ID)
	if tr.AutoStart("shop", "deployment-orders", now.Add(time.Minute), build) {
		t.Error("cooldown not applied")
	}
	if !tr.AutoStart("shop", "deployment-other", now.Add(time.Minute), build) {
		t.Error("another workload should start")
	}
	if tr.AutoStart("shop", "deployment-third", now.Add(2*time.Minute), build) {
		t.Error("hourly cap not applied")
	}
	for _, v := range tr.List("", "") {
		wait(t, tr, v.ID)
	}
	if len(*reqs) != 2 {
		t.Errorf("%d requests, want 2", len(*reqs))
	}
	if tr.List("", "")[0].By != "auto" {
		t.Error("auto triages should say so")
	}
}
