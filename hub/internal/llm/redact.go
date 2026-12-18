package llm

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Redactor replaces IP addresses with labels that keep what matters for a
// review (private, public, cloud metadata) and maps them back afterwards.
// Use one Redactor per request.
type Redactor struct {
	on      bool
	toLabel map[string]string
	toIP    map[string]string
	n       map[string]int
}

var ipRE = regexp.MustCompile(`\[[0-9a-fA-F:.]+\]|\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// NewRedactor returns a redactor; off, it changes nothing.
func NewRedactor(on bool) *Redactor {
	return &Redactor{on: on, toLabel: map[string]string{}, toIP: map[string]string{}, n: map[string]int{}}
}

func (r *Redactor) label(raw string) string {
	addr, err := netip.ParseAddr(strings.Trim(raw, "[]"))
	if err != nil {
		return raw
	}
	if l, ok := r.toLabel[raw]; ok {
		return l
	}
	var class string
	switch {
	case addr.IsLoopback():
		return raw // allowed anyway; nothing to hide
	case addr == netip.MustParseAddr("169.254.169.254") || addr == netip.MustParseAddr("fd00:ec2::254"):
		class = "cloud-metadata-ip"
	case addr.IsLinkLocalUnicast():
		class = "link-local-ip"
	case addr.IsPrivate():
		class = "private-ip"
	default:
		class = "public-ip"
	}
	r.n[class]++
	l := fmt.Sprintf("<%s-%d>", class, r.n[class])
	if class == "cloud-metadata-ip" {
		l = "<cloud-metadata-ip>"
	}
	r.toLabel[raw], r.toIP[l] = l, raw
	return l
}

// Str redacts the addresses in s.
func (r *Redactor) Str(s string) string {
	if !r.on {
		return s
	}
	return ipRE.ReplaceAllStringFunc(s, r.label)
}

// List redacts every string of l.
func (r *Redactor) List(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = r.Str(s)
	}
	return out
}

// Restore puts the real addresses back into the model's text.
func (r *Redactor) Restore(s string) string {
	for l, ip := range r.toIP {
		s = strings.ReplaceAll(s, l, ip)
	}
	return s
}
