// Package knowledge loads the shield's knowledge base: what eBPF can block,
// track and not see, how to rate what was observed, and the actions that
// follow. The hub uses it to tag violations and to check the AI triage's
// answers; the triage prompt includes it.
package knowledge

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
)

//go:embed knowledge.json
var builtin []byte

// Base is the whole knowledge base.
type Base struct {
	Version      string            `json:"version"`
	About        string            `json:"about"`
	Severity     map[string]string `json:"severity"`
	Fields       map[string]string `json:"fields"`
	Capabilities []Capability      `json:"capabilities"`
	Limits       []Limit           `json:"limits"`
	Actions      []Action          `json:"actions"`
	Rules        []string          `json:"rules"`

	raw []byte
}

// Capability is one thing eBPF can block or track.
type Capability struct {
	ID           string   `json:"id"`
	Category     string   `json:"category"`
	Title        string   `json:"title"`
	Generic      bool     `json:"generic,omitempty"`
	EBPF         string   `json:"ebpf"` // block, track, none
	Hook         string   `json:"hook"`
	Shield       string   `json:"shield"` // enforced, tracked, not-built
	Match        *Match   `json:"match,omitempty"`
	Meaning      string   `json:"meaning"`
	BaseSeverity string   `json:"baseSeverity"`
	MITRE        []string `json:"mitre"`
	Actions      []string `json:"actions"`
}

// Match tags violations with a capability.
type Match struct {
	Kinds   []string `json:"kinds,omitempty"`
	Actions []string `json:"actions,omitempty"`
	Path    string   `json:"path,omitempty"`
	IPClass string   `json:"ipClass,omitempty"` // metadata, loopback, private, public

	re *regexp.Regexp
}

// Limit is something eBPF (or this shield) cannot block or see.
type Limit struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Why        string   `json:"why"`
	Example    string   `json:"example"`
	Compensate []string `json:"compensate"`
}

// Action is a next step. Hub actions can be applied from the dashboard;
// the others are for people to do.
type Action struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Hub         string `json:"hub"` // quarantine, freeze, set-mode, exclude, capture, or "" (manual)
	Mode        string `json:"mode,omitempty"`
	Target      string `json:"target"` // pod, kind:value, or ""
	Description string `json:"description"`
	Disruptive  bool   `json:"disruptive,omitempty"`
}

// Load reads the knowledge base from file, or the built-in one when file
// is empty.
func Load(file string) (*Base, error) {
	raw := builtin
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	var b Base
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("knowledge: %w", err)
	}
	b.raw = raw
	return &b, b.check()
}

func (b *Base) check() error {
	actions := map[string]bool{}
	for _, a := range b.Actions {
		actions[a.ID] = true
		if a.Hub != "" && !slices.Contains([]string{"quarantine", "freeze", "set-mode", "exclude", "capture"}, a.Hub) {
			return fmt.Errorf("knowledge: action %s: unknown hub action %q", a.ID, a.Hub)
		}
		if a.Hub == "set-mode" && a.Mode != "watch" && a.Mode != "block" && a.Mode != "learn" {
			return fmt.Errorf("knowledge: action %s: set-mode needs mode learn, watch or block", a.ID)
		}
	}
	for i := range b.Capabilities {
		c := &b.Capabilities[i]
		for _, a := range c.Actions {
			if !actions[a] {
				return fmt.Errorf("knowledge: capability %s: unknown action %s", c.ID, a)
			}
		}
		if c.Match != nil && c.Match.Path != "" {
			re, err := regexp.Compile(c.Match.Path)
			if err != nil {
				return fmt.Errorf("knowledge: capability %s: %w", c.ID, err)
			}
			c.Match.re = re
		}
	}
	for _, l := range b.Limits {
		for _, a := range l.Compensate {
			if !actions[a] {
				return fmt.Errorf("knowledge: limit %s: unknown action %s", l.ID, a)
			}
		}
	}
	return nil
}

// JSON is the knowledge base as loaded (for the prompt and the API).
func (b *Base) JSON() []byte { return b.raw }

// Tag returns the capabilities an observed violation matches, specific
// ones first; generic ones only when nothing specific matched.
func (b *Base) Tag(action, kind, path string) []string {
	var specific, generic []string
	for _, c := range b.Capabilities {
		if c.Match == nil || !c.Match.matches(action, kind, path) {
			continue
		}
		if c.Generic {
			generic = append(generic, c.ID)
		} else {
			specific = append(specific, c.ID)
		}
	}
	if len(specific) > 0 {
		return specific
	}
	return generic
}

func (m *Match) matches(action, kind, path string) bool {
	if len(m.Kinds) > 0 && !slices.Contains(m.Kinds, kind) {
		return false
	}
	if len(m.Actions) > 0 && !slices.Contains(m.Actions, action) {
		return false
	}
	if m.re != nil && !m.re.MatchString(path) {
		return false
	}
	if m.IPClass != "" && IPClass(path) != m.IPClass {
		return false
	}
	return true
}

// IPClass classifies the address of "ip:port" (or a bare IP): metadata,
// loopback, link-local, private, public, or "" when it is not an address.
func IPClass(s string) string {
	host := s
	if ap, err := netip.ParseAddrPort(s); err == nil {
		host = ap.Addr().String()
	} else if i := strings.LastIndex(s, ":"); i > 0 && strings.Count(s, ":") == 1 {
		host = s[:i]
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	switch {
	case addr == netip.MustParseAddr("169.254.169.254") || addr == netip.MustParseAddr("fd00:ec2::254"):
		return "metadata"
	case addr.IsLoopback():
		return "loopback"
	case addr.IsLinkLocalUnicast():
		return "link-local"
	case addr.IsPrivate():
		return "private"
	}
	return "public"
}

// Capability returns one capability by id.
func (b *Base) Capability(id string) (Capability, bool) {
	i := slices.IndexFunc(b.Capabilities, func(c Capability) bool { return c.ID == id })
	if i < 0 {
		return Capability{}, false
	}
	return b.Capabilities[i], true
}

// Limit returns one limit by id.
func (b *Base) Limit(id string) (Limit, bool) {
	i := slices.IndexFunc(b.Limits, func(l Limit) bool { return l.ID == id })
	if i < 0 {
		return Limit{}, false
	}
	return b.Limits[i], true
}

// Action returns one action by id.
func (b *Base) Action(id string) (Action, bool) {
	i := slices.IndexFunc(b.Actions, func(a Action) bool { return a.ID == id })
	if i < 0 {
		return Action{}, false
	}
	return b.Actions[i], true
}
