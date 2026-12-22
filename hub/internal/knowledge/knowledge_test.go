package knowledge

import (
	"slices"
	"testing"
)

func TestBuiltinLoads(t *testing.T) {
	b, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Capabilities) < 30 || len(b.Limits) < 10 || len(b.Actions) < 15 || len(b.Rules) < 5 {
		t.Errorf("knowledge base looks truncated: %d/%d/%d/%d", len(b.Capabilities), len(b.Limits), len(b.Actions), len(b.Rules))
	}
}

func TestTag(t *testing.T) {
	b, _ := Load("")
	cases := []struct {
		action, kind, path string
		want               string
		not                string
	}{
		{"denied", "exec", "/bin/bash", "exec-shell", "exec-unexpected"},
		{"would-deny", "exec", "/usr/bin/id", "exec-recon", ""},
		{"denied", "exec", "/usr/bin/curl", "exec-downloader", ""},
		{"denied", "exec", "/tmp/x", "exec-from-temp", ""},
		{"denied", "exec", "/opt/app/bin/server", "exec-unexpected", ""},
		{"denied", "execFile", "/opt/tool -> /usr/bin/id", "exec-swapped-file", ""},
		{"denied", "new-executable", "/app/run", "new-executable", ""},
		{"decoy-opened", "decoy", "/root/.aws/credentials", "decoy-opened", ""},
		{"denied", "connect", "169.254.169.254:80", "connect-metadata", "connect-public"},
		{"denied", "connect", "203.0.113.9:4444", "connect-shell-port", ""},
		{"denied", "connect", "203.0.113.9:4444", "connect-public", ""},
		{"denied", "connect", "10.96.0.1:443", "connect-cluster-control", ""},
		{"denied", "connect", "10.1.2.3:5432", "connect-private", "connect-public"},
		{"denied", "connect", "8.8.8.8:53", "connect-public", ""},
		{"denied", "write", "/tmp/pwned", "write-temp", "write-unexpected"},
		{"denied", "write", "/etc/cron.d/x", "write-system", ""},
		{"denied", "write", "/data/cache/x", "write-unexpected", ""},
	}
	for _, c := range cases {
		got := b.Tag(c.action, c.kind, c.path)
		if !slices.Contains(got, c.want) {
			t.Errorf("%s %s %s: got %v, want %s", c.action, c.kind, c.path, got, c.want)
		}
		if c.not != "" && slices.Contains(got, c.not) {
			t.Errorf("%s %s %s: got %v, must not have %s", c.action, c.kind, c.path, got, c.not)
		}
	}
}

func TestIPClass(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.1:80": "private", "[::1]:80": "loopback", "1.1.1.1": "public",
		"169.254.169.254:80": "metadata", "/bin/sh": "", "[fd00:ec2::254]:80": "metadata"} {
		if got := IPClass(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
