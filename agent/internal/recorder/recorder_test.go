package recorder

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRedact(t *testing.T) {
	in := "POST /login?token=abc123&x=1 HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer xyz\r\nCookie: sid=42\r\n\r\npassword=hunter2&user=bob {\"api_key\": \"k\\\"ey\"}"
	out := string(Redact([]byte(in)))
	for _, secret := range []string{"abc123", "Bearer xyz", "sid=42", "hunter2", `k\"ey`} {
		if strings.Contains(out, secret) {
			t.Errorf("%q not redacted in %q", secret, out)
		}
	}
	for _, keep := range []string{"x=1", "Host: a", "user=bob", "POST /login"} {
		if !strings.Contains(out, keep) {
			t.Errorf("%q lost in %q", keep, out)
		}
	}
}

func TestRequestsJoinAndSplit(t *testing.T) {
	r := New()
	t0 := time.Now()
	r.AddRead("p", 1, 5, t0, []byte("POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\n"))
	r.AddRead("p", 1, 5, t0.Add(10*time.Millisecond), []byte("body"))
	r.AddRead("p", 1, 5, t0.Add(20*time.Millisecond), []byte("GET /next HTTP/1.1\r\n\r\n"))
	r.AddRead("p", 1, 6, t0.Add(30*time.Millisecond), []byte("GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: kube-probe/1.33\r\n\r\n"))
	rec := r.Snapshot("p")
	if len(rec.Requests) != 2 || !strings.HasSuffix(rec.Requests[0].Text, "body") || !rec.Requests[1].HTTP {
		t.Fatalf("got %+v", rec.Requests)
	}
}

func TestEventRing(t *testing.T) {
	r := New()
	for i := 0; i < MaxEvents+10; i++ {
		r.AddEvent("p", Event{Kind: "exec", Detail: fmt.Sprint(i)})
	}
	ev := r.Snapshot("p").Events
	if len(ev) != MaxEvents || ev[0].Detail != "10" || ev[len(ev)-1].Detail != fmt.Sprint(MaxEvents+9) {
		t.Fatalf("ring order: first %s last %s len %d", ev[0].Detail, ev[len(ev)-1].Detail, len(ev))
	}
}
