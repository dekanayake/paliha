// Package auth adds single sign-on (OIDC) and roles to the hub API, and a
// shared token for agents.
//
// Roles:
//
//	viewer  read everything
//	app     viewer + change profiles (mode, capture, exclusions) in its
//	        own namespaces
//	admin   everything, including the kill switch
package auth

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
)

type Role string

const (
	Viewer Role = "viewer"
	App    Role = "app"
	Admin  Role = "admin"
)

// Policy maps login subjects to roles. A subject is "email:<address>" or
// "group:<name>" (from the ID token's groups claim).
type Policy struct {
	Admins   []string  `json:"admins"`
	AppTeams []AppTeam `json:"appTeams"`
	// DefaultRole for any other signed-in user: "viewer" or "" (no access).
	DefaultRole Role `json:"defaultRole"`
}

type AppTeam struct {
	Subjects   []string `json:"subjects"`
	Namespaces []string `json:"namespaces"`
}

// User is a signed-in person.
type User struct {
	Email      string   `json:"email"`
	Groups     []string `json:"groups,omitempty"`
	Role       Role     `json:"role"`
	Namespaces []string `json:"namespaces,omitempty"` // for app
}

// LoadPolicy reads a JSON policy file.
func LoadPolicy(file string) (Policy, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return Policy{}, err
	}
	var p Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return Policy{}, fmt.Errorf("parse %s: %w", file, err)
	}
	return p, nil
}

func subjects(email string, groups []string) []string {
	out := []string{"email:" + strings.ToLower(email)}
	for _, g := range groups {
		out = append(out, "group:"+g)
	}
	return out
}

func matches(list, subs []string) bool {
	for _, s := range list {
		if strings.HasPrefix(s, "email:") {
			s = strings.ToLower(s)
		}
		if slices.Contains(subs, s) {
			return true
		}
	}
	return false
}

// Resolve gives the user's role; ok is false when the user has no access.
func (p Policy) Resolve(email string, groups []string) (User, bool) {
	u := User{Email: email, Groups: groups}
	subs := subjects(email, groups)
	if matches(p.Admins, subs) {
		u.Role = Admin
		return u, true
	}
	for _, t := range p.AppTeams {
		if matches(t.Subjects, subs) {
			u.Role = App
			for _, ns := range t.Namespaces {
				if !slices.Contains(u.Namespaces, ns) {
					u.Namespaces = append(u.Namespaces, ns)
				}
			}
		}
	}
	if u.Role == App {
		return u, true
	}
	if p.DefaultRole == Viewer {
		u.Role = Viewer
		return u, true
	}
	return u, false
}

// CanChangeProfile reports whether u may change a profile in namespace ns.
func (u User) CanChangeProfile(ns string) bool {
	return u.Role == Admin || (u.Role == App && slices.Contains(u.Namespaces, ns))
}
