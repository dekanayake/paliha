package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionCookie = "shield_session"
	stateCookie   = "shield_oidc_state"
	sessionTTL    = 8 * time.Hour
)

// Config for New.
type Config struct {
	Issuer       string // public issuer URL, as browsers and tokens see it
	InternalURL  string // optional: where the hub reaches the issuer (in-cluster service)
	ClientID     string
	ClientSecret string
	RedirectURL  string // https://<hub>/auth/callback
	SessionKey   []byte // >= 32 bytes
	Policy       Policy
	AgentToken   string // required on POST /api/v1/observations when set
}

// Auth wraps the hub's handler.
type Auth struct {
	cfg      Config
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	codec    sessionCodec
	client   *http.Client
}

// New discovers the issuer. Use NewAgentOnly when there is no SSO.
func New(ctx context.Context, c Config) (*Auth, error) {
	if len(c.SessionKey) < 32 {
		return nil, errors.New("session key must be at least 32 bytes")
	}
	client := http.DefaultClient
	if c.InternalURL != "" {
		pub, err := url.Parse(c.Issuer)
		if err != nil {
			return nil, err
		}
		in, err := url.Parse(c.InternalURL)
		if err != nil {
			return nil, err
		}
		client = &http.Client{Timeout: 15 * time.Second, Transport: rewriteHost{from: pub.Host, toScheme: in.Scheme, toHost: in.Host}}
	}
	ctx = oidc.ClientContext(ctx, client)
	prov, err := oidc.NewProvider(ctx, c.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	return &Auth{
		cfg: c,
		oauth: oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, RedirectURL: c.RedirectURL,
			Endpoint: prov.Endpoint(), Scopes: []string{oidc.ScopeOpenID, "email", "profile", "groups"}},
		verifier: prov.Verifier(&oidc.Config{ClientID: c.ClientID}),
		codec:    sessionCodec{key: c.SessionKey},
		client:   client,
	}, nil
}

// NewAgentOnly checks only the agent token; the UI and API stay open.
func NewAgentOnly(token string) *Auth { return &Auth{cfg: Config{AgentToken: token}} }

func (a *Auth) sso() bool { return a.verifier != nil }

// rewriteHost sends requests for the public issuer host to the internal
// address (split horizon: browsers use one URL, the hub another).
type rewriteHost struct{ from, toScheme, toHost string }

func (r rewriteHost) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host == r.from {
		req = req.Clone(req.Context())
		req.URL.Scheme, req.URL.Host = r.toScheme, r.toHost
	}
	return http.DefaultTransport.RoundTrip(req)
}

type ctxKey struct{}

// UserFrom returns the signed-in user; ok is false without SSO.
func UserFrom(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(ctxKey{}).(User)
	return u, ok
}

// Wrap enforces the agent token, sign-in and roles in front of next.
func (a *Auth) Wrap(next http.Handler) http.Handler {
	mux := http.NewServeMux()
	if a.sso() {
		mux.HandleFunc("GET /auth/login", a.login)
		mux.HandleFunc("GET /auth/callback", a.callback)
		mux.HandleFunc("GET /auth/logout", a.logout)
	}
	mux.HandleFunc("GET /api/v1/me", func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.current(r)
		if !ok && a.sso() {
			http.Error(w, "sign in at /auth/login", http.StatusUnauthorized)
			return
		}
		if !a.sso() {
			u = User{Email: "anonymous", Role: Admin}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"user": u, "sso": a.sso()})
	})
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/healthz" || r.URL.Path == "/metrics":
			next.ServeHTTP(w, r)
			return
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/observations":
			if a.cfg.AgentToken != "" && !a.agentOK(r) {
				http.Error(w, "agent token required", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if !a.sso() {
			next.ServeHTTP(w, r)
			return
		}
		u, ok := a.current(r)
		if !ok {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				http.Error(w, "sign in at /auth/login", http.StatusUnauthorized)
			} else {
				http.Redirect(w, r, "/auth/login", http.StatusFound)
			}
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if err := allowed(u, r); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	}))
	return mux
}

// allowed decides writes by role. Reads are open to every signed-in user.
func allowed(u User, r *http.Request) error {
	if u.Role == Admin {
		return nil
	}
	// POST /api/v1/profiles/{ns}/{name}/{mode|capture|exclude|decoys|review|recommendation|triage|triage-action}
	// POST /api/v1/pods/{ns}/{pod}/{quarantine|release}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) == 6 && parts[0] == "api" && (parts[2] == "profiles" || parts[2] == "pods") && u.CanChangeProfile(parts[3]) {
		return nil
	}
	return fmt.Errorf("role %s may not %s %s", u.Role, r.Method, r.URL.Path)
}

func (a *Auth) agentOK(r *http.Request) bool {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(got), []byte(a.cfg.AgentToken)) == 1
}

func (a *Auth) current(r *http.Request) (User, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || a.codec.key == nil {
		return User{}, false
	}
	return a.codec.user(c.Value, time.Now())
}

func secure(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	state := base64.RawURLEncoding.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Value: a.codec.encode(state), Path: "/auth", MaxAge: 600,
		HttpOnly: true, Secure: secure(r), SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, a.oauth.AuthCodeURL(state), http.StatusFound)
}

func (a *Auth) callback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(stateCookie)
	var state string
	if err != nil || a.codec.decode(c.Value, &state) != nil || state != r.URL.Query().Get("state") {
		http.Error(w, "bad or expired login state; start again at /auth/login", http.StatusBadRequest)
		return
	}
	ctx := oidc.ClientContext(r.Context(), a.client)
	tok, err := a.oauth.Exchange(ctx, r.URL.Query().Get("code"))
	if err != nil {
		http.Error(w, "code exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := a.verifier.Verify(ctx, raw)
	if err != nil {
		http.Error(w, "invalid ID token: "+err.Error(), http.StatusUnauthorized)
		return
	}
	var claims struct {
		Email    string   `json:"email"`
		Verified *bool    `json:"email_verified"`
		Groups   []string `json:"groups"`
	}
	if err := idt.Claims(&claims); err != nil || claims.Email == "" {
		http.Error(w, "ID token has no email", http.StatusUnauthorized)
		return
	}
	if claims.Verified != nil && !*claims.Verified {
		http.Error(w, "email not verified", http.StatusForbidden)
		return
	}
	u, ok := a.cfg.Policy.Resolve(claims.Email, claims.Groups)
	if !ok {
		http.Error(w, claims.Email+" has no role on this hub", http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Path: "/auth", MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: a.codec.encode(session{User: u, Expires: time.Now().Add(sessionTTL).Unix()}),
		Path: "/", MaxAge: int(sessionTTL.Seconds()), HttpOnly: true, Secure: secure(r), SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/", http.StatusFound)
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1})
	_, _ = w.Write([]byte("signed out\n"))
}
