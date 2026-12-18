package metrics

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExposition(t *testing.T) {
	r := New()
	r.Inc("shield_events_total", "Events.", "kind", "exec")
	r.Inc("shield_events_total", "Events.", "kind", "exec")
	r.Set("shield_up", "Up.", 1)
	r.OnScrape(func(set func(string, string, string, float64, ...string)) {
		set("shield_live", "Live.", "gauge", 3, "a", `x"y`)
	})
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body, _ := io.ReadAll(rec.Body)
	for _, want := range []string{
		"# TYPE shield_events_total counter", `shield_events_total{kind="exec"} 2`,
		"shield_up 1", `shield_live{a="x\"y"} 3`, "go_goroutines",
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("missing %q in\n%s", want, body)
		}
	}
}
