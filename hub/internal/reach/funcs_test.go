package reach

import "testing"

func TestFuncCalls(t *testing.T) {
	got := FuncCalls([]Seen{
		{Kind: "func", Name: "CVE-2022-37434 zlib CRITICAL /app/zvuln.so:inflateGetHeader", Count: 3},
		{Kind: "func", Name: "CVE-2022-37434 zlib CRITICAL /app/zvuln.so:inflateGetHeader", Count: 2}, // another pod
		{Kind: "func", Name: "garbage"},
		{Kind: "lib", Name: "libz.so.1"},
	})
	cs := got["CVE-2022-37434"]
	if len(got) != 1 || len(cs) != 1 || cs[0].Package != "zlib" || cs[0].Severity != "CRITICAL" || cs[0].Site != "/app/zvuln.so:inflateGetHeader" {
		t.Fatalf("got %+v", got)
	}
	if ev := FuncEvidence(cs); ev[0] != "vulnerable function /app/zvuln.so:inflateGetHeader called (5 times)" {
		t.Fatalf("evidence %q", ev)
	}
}
