package review

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"shield/hub/internal/cluster"
	"shield/hub/internal/llm"
)

func input() Input {
	return Input{
		Namespace: "shop", Name: "deployment-orders", Workload: cluster.Workload{Namespace: "shop", Kind: "Deployment", Name: "orders"},
		Mode: "watch", Images: []string{"acme-orders:1"},
		Exec:    []string{"/usr/bin/python3", "/bin/sh", "/usr/bin/id"},
		Connect: []string{"10.96.0.20:5432", "169.254.169.254:80"},
		Write:   []string{"/tmp/"},
		Drift:   []string{"exec:/usr/bin/gunicorn", "connect:203.0.113.9:443"},
	}
}

// fakeClaude answers every request with the given structured output and
// records the request body.
func fakeClaude(t *testing.T, answer string, stop string) (*httptest.Server, *string) {
	t.Helper()
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		text, _ := json.Marshal(answer)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5",
			"content":[{"type":"text","text":`+string(text)+`}],"stop_reason":"`+stop+`","stop_sequence":null,
			"usage":{"input_tokens":1200,"output_tokens":300}}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func reviewer(url string) *Reviewer {
	return &Reviewer{LLM: &llm.Client{API: anthropic.NewClient(option.WithAPIKey("test"), option.WithBaseURL(url), option.WithMaxRetries(0)),
		Model: "claude-opus-5-5", Effort: "high"}, RedactIPs: true, Timeout: 10 * time.Second}
}

func wait(t *testing.T, r *Reviewer, id string) Review {
	t.Helper()
	for i := 0; i < 200; i++ {
		for _, v := range r.List("", "") {
			if v.ID == id && v.Status != "running" {
				return v
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("review did not finish")
	return Review{}
}

func TestReviewEndToEnd(t *testing.T) {
	ans := `{"verdict":"needs-changes","summary":"Learned a shell and id; <cloud-metadata-ip> reachable.",
	"recommendations":[
	 {"action":"exclude","kind":"exec","value":"/usr/bin/id","mode":"","risk":"high","reason":"recon"},
	 {"action":"exclude","kind":"connect","value":"<cloud-metadata-ip>:80","mode":"","risk":"high","reason":"metadata"},
	 {"action":"exclude","kind":"exec","value":"/usr/bin/curl","mode":"","risk":"high","reason":"not in profile"},
	 {"action":"allow","kind":"exec","value":"/usr/bin/gunicorn","mode":"","risk":"low","reason":"app server"},
	 {"action":"set_mode","kind":"","value":"","mode":"block","risk":"low","reason":"looks fine"},
	 {"action":"note","kind":"","value":"","mode":"","risk":"medium","reason":"<public-ip-1> drift is odd"},
	 {"action":"delete_everything","kind":"","value":"","mode":"","risk":"high","reason":"x"}]}`
	srv, req := fakeClaude(t, ans, "end_turn")
	r := reviewer(srv.URL)
	rv, err := r.Start(input(), "admin@example.com", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Start(input(), "x", time.Now()); err == nil {
		t.Error("second review of a running profile should be refused")
	}
	got := wait(t, r, rv.ID)
	if got.Status != "done" || got.Verdict != "needs-changes" {
		t.Fatalf("status %s verdict %s err %s", got.Status, got.Verdict, got.Error)
	}

	// The request: IPs redacted, structured output, fallbacks on.
	// (the system prompt names 169.254.169.254 itself, so look for ip:port)
	for _, leak := range []string{"10.96.0.20", "169.254.169.254:80", "203.0.113.9"} {
		if strings.Contains(*req, leak) {
			t.Errorf("request leaks %s", leak)
		}
	}
	var sent struct {
		Messages []struct {
			Content []struct{ Text string } `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(*req), &sent); err != nil || len(sent.Messages) != 1 {
		t.Fatalf("request: %v", err)
	}
	text := sent.Messages[0].Content[0].Text
	for _, want := range []string{"<private-ip-1>:5432", "<cloud-metadata-ip>:80"} {
		if !strings.Contains(text, want) {
			t.Errorf("user message lacks %s", want)
		}
	}
	for _, want := range []string{"json_schema", `"fallbacks":"default"`, `"effort":"high"`} {
		if !strings.Contains(*req, want) {
			t.Errorf("request lacks %s", want)
		}
	}

	byValue := map[string]Rec{}
	for _, rec := range got.Recs {
		byValue[rec.Action+" "+rec.Kind+" "+rec.Value+rec.Mode] = rec
	}
	expect := map[string]string{
		"exclude exec /usr/bin/id":           StPending,
		"exclude connect 169.254.169.254:80": StPending, // label mapped back
		"exclude exec /usr/bin/curl":         StInvalid,
		"allow exec /usr/bin/gunicorn":       StPending,
		"set_mode  block":                    StInvalid, // never block
		"note  ":                             StInfo,
	}
	for k, st := range expect {
		if byValue[k].Status != st {
			t.Errorf("%q: status %q, want %q", k, byValue[k].Status, st)
		}
	}
	if len(got.Recs) != len(expect) {
		t.Errorf("%d recommendations, want %d (unknown action dropped)", len(got.Recs), len(expect))
	}
	if !strings.Contains(got.Summary, "169.254.169.254") || !strings.Contains(byValue["note  "].Reason, "203.0.113.9") {
		t.Errorf("labels not restored: %q / %q", got.Summary, byValue["note  "].Reason)
	}
	if got.InputTokens != 1200 || got.OutputTokens != 300 {
		t.Errorf("usage %d/%d", got.InputTokens, got.OutputTokens)
	}
	if p := r.Pending()["shop/deployment-orders"]; p != 3 {
		t.Errorf("pending %d, want 3", p)
	}

	// Decide: apply calls back, dismiss does not, a second apply is refused.
	id := byValue["exclude exec /usr/bin/id"].ID
	calls := 0
	apply := func(Review, Rec) error { calls++; return nil }
	if rec, err := r.Decide(got.ID, id, "apply", "", "admin", time.Now(), apply); err != nil || rec.Status != StApplied || rec.By != "admin" {
		t.Fatalf("apply: %+v %v", rec, err)
	}
	if _, err := r.Decide(got.ID, id, "apply", "", "admin", time.Now(), apply); err == nil {
		t.Error("applying twice should fail")
	}
	failing := func(Review, Rec) error { return errors.New("profile changed") }
	gid := byValue["allow exec /usr/bin/gunicorn"].ID
	if _, err := r.Decide(got.ID, gid, "apply", "", "admin", time.Now(), failing); err == nil {
		t.Error("a failed apply should be reported")
	}
	if rec, err := r.Decide(got.ID, gid, "dismiss", "expected", "admin", time.Now(), apply); err != nil || rec.Status != StDismissed {
		t.Errorf("dismiss: %+v %v", rec, err)
	}
	if calls != 1 {
		t.Errorf("apply called %d times, want 1", calls)
	}

	// Persist and restore.
	b, changed, err := r.Marshal()
	if err != nil || !changed {
		t.Fatalf("marshal: %v %v", changed, err)
	}
	r2 := &Reviewer{}
	if err := r2.Restore(b); err != nil {
		t.Fatal(err)
	}
	if l := r2.List("shop", "deployment-orders"); len(l) != 1 || l[0].Recs[0].Status != StApplied {
		t.Errorf("restored %+v", l)
	}
}

func TestReviewRefusal(t *testing.T) {
	srv, _ := fakeClaude(t, "", "refusal")
	r := reviewer(srv.URL)
	rv, _ := r.Start(input(), "a", time.Now())
	if got := wait(t, r, rv.ID); got.Status != "failed" || !strings.Contains(got.Error, "declined") {
		t.Errorf("got %s %q", got.Status, got.Error)
	}
}

func TestAllowWhileLearningIsInvalid(t *testing.T) {
	in := input()
	in.Mode = "learn"
	recs := validate(in, []struct {
		Action string `json:"action"`
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Mode   string `json:"mode"`
		Risk   string `json:"risk"`
		Reason string `json:"reason"`
	}{{Action: "allow", Kind: "exec", Value: "/usr/bin/gunicorn", Risk: "low"}, {Action: "set_mode", Mode: "learn", Risk: "low"}})
	if len(recs) != 1 || recs[0].Status != StInvalid {
		t.Errorf("got %+v (set_mode to the current mode is dropped)", recs)
	}
}

func TestRedactorOff(t *testing.T) {
	if got := llm.NewRedactor(false).Str("10.96.0.20:5432"); got != "10.96.0.20:5432" {
		t.Errorf("got %s", got)
	}
}
