package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

var pol = Policy{
	Admins:      []string{"group:security-admins", "email:Boss@example.com"},
	AppTeams:    []AppTeam{{Subjects: []string{"email:app@example.com"}, Namespaces: []string{"demo-pyyaml"}}},
	DefaultRole: Viewer,
}

func TestResolve(t *testing.T) {
	cases := []struct {
		email  string
		groups []string
		role   Role
	}{
		{"boss@example.com", nil, Admin},
		{"x@example.com", []string{"security-admins"}, Admin},
		{"app@example.com", nil, App},
		{"someone@example.com", nil, Viewer},
	}
	for _, c := range cases {
		if u, ok := pol.Resolve(c.email, c.groups); !ok || u.Role != c.role {
			t.Errorf("%s: got %v %v, want %v", c.email, u.Role, ok, c.role)
		}
	}
	if _, ok := (Policy{}).Resolve("a@b", nil); ok {
		t.Error("no default role should deny")
	}
}

func TestSessionAndRoles(t *testing.T) {
	a := &Auth{codec: sessionCodec{key: []byte("0123456789abcdef0123456789abcdef")}, verifier: nil}
	app, _ := pol.Resolve("app@example.com", nil)
	cookie := a.codec.encode(session{User: app, Expires: time.Now().Add(time.Hour).Unix()})
	if u, ok := a.codec.user(cookie, time.Now()); !ok || u.Email != "app@example.com" {
		t.Fatal("session round trip")
	}
	if _, ok := a.codec.user(cookie+"x", time.Now()); ok {
		t.Fatal("tampered cookie accepted")
	}
	if _, ok := a.codec.user(cookie, time.Now().Add(2*time.Hour)); ok {
		t.Fatal("expired cookie accepted")
	}
	req := func(path string) *http.Request { return httptest.NewRequest("POST", path, nil) }
	if allowed(app, req("/api/v1/profiles/demo-pyyaml/deployment-x/mode")) != nil {
		t.Error("app team denied in own namespace")
	}
	if allowed(app, req("/api/v1/profiles/demo-struts/deployment-x/mode")) == nil {
		t.Error("app team allowed in other namespace")
	}
	if allowed(app, req("/api/v1/pods/demo-pyyaml/pyyaml-rce-1/quarantine")) != nil {
		t.Error("app team may not quarantine in own namespace")
	}
	if allowed(app, req("/api/v1/pods/demo-struts/struts-1/quarantine")) == nil {
		t.Error("app team allowed to quarantine in other namespace")
	}
	if allowed(app, req("/api/v1/killswitch")) == nil {
		t.Error("app team allowed kill switch")
	}
}

func TestAgentToken(t *testing.T) {
	h := NewAgentOnly("tok").Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	r := httptest.NewRequest("POST", "/api/v1/observations", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("no token: %d", w.Code)
	}
	r.Header.Set("Authorization", "Bearer tok")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 202 {
		t.Fatalf("token: %d", w.Code)
	}
}
