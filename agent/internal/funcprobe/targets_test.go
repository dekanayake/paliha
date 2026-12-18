package funcprobe

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadTargets(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "t.json")
	if ts, err := LoadTargets(f); err != nil || ts != nil {
		t.Fatalf("missing file: %v %v", ts, err)
	}
	os.WriteFile(f, []byte(`[{"cve":"CVE-2022-37434","package":"zlib","severity":"critical","image":"cve-2022-37434","path":"/app/zvuln.so","symbols":["inflateGetHeader","inflate"]}]`), 0o600)
	ts, err := LoadTargets(f)
	if err != nil {
		t.Fatal(err)
	}
	sites := Sites(ts)
	if len(sites) != 2 {
		t.Fatalf("sites = %d", len(sites))
	}
	if got, want := sites[0].Name(), "CVE-2022-37434 zlib CRITICAL /app/zvuln.so:inflateGetHeader"; got != want {
		t.Fatalf("name %q, want %q", got, want)
	}
	os.WriteFile(f, []byte(`[{"cve":"X","path":"rel","symbols":["a"]}]`), 0o600)
	if _, err := LoadTargets(f); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestContainerID(t *testing.T) {
	if ContainerID("containerd://abc") != "abc" || ContainerID("abc") != "abc" {
		t.Fatal("container id")
	}
}
