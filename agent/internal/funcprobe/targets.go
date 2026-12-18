// Package funcprobe reports the first call of configured vulnerable
// functions in each container: function-level reachability, finer than
// "the library was loaded". It also covers code a scanner cannot see, such
// as a library statically linked into another file.
package funcprobe

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Target is one vulnerable function list in one file, from the
// functionTargets Helm value.
type Target struct {
	CVE      string   `json:"cve"`
	Package  string   `json:"package"`
	Severity string   `json:"severity"`
	Image    string   `json:"image"` // substring of the container image; "" matches all
	Path     string   `json:"path"`  // file inside the container
	Symbols  []string `json:"symbols"`
}

// Site is one function: what a uprobe is attached to. Its index in the
// list is the attach cookie the kernel hands back.
type Site struct {
	Target
	Symbol string
}

// Name is the observation name sent to the hub:
// "<cve> <package> <severity> <path>:<symbol>".
func (s Site) Name() string {
	sev := s.Severity
	if sev == "" {
		sev = "UNKNOWN"
	}
	return fmt.Sprintf("%s %s %s %s:%s", s.CVE, s.Package, strings.ToUpper(sev), s.Path, s.Symbol)
}

// LoadTargets reads a JSON list of targets. A missing file means none.
func LoadTargets(file string) ([]Target, error) {
	b, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ts []Target
	if err := json.Unmarshal(b, &ts); err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	for i, t := range ts {
		if t.CVE == "" || !strings.HasPrefix(t.Path, "/") || len(t.Symbols) == 0 {
			return nil, fmt.Errorf("target %d: cve, an absolute path and symbols are required", i)
		}
	}
	return ts, nil
}

// Sites flattens targets into one site per symbol.
func Sites(ts []Target) []Site {
	var out []Site
	for _, t := range ts {
		for _, s := range t.Symbols {
			out = append(out, Site{Target: t, Symbol: s})
		}
	}
	return out
}

// ContainerID strips the runtime prefix from a status container ID,
// e.g. "containerd://abc" -> "abc".
func ContainerID(statusID string) string {
	if _, id, ok := strings.Cut(statusID, "://"); ok {
		return id
	}
	return statusID
}
