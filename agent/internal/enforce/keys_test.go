package enforce

import "testing"

func TestHashAddrRoundTrip(t *testing.T) {
	var a [16]uint8
	copy(a[:], []byte{10, 96, 0, 10})
	s := FormatAddr(afInet, 53, a)
	if s != "10.96.0.10:53" {
		t.Fatalf("FormatAddr = %s", s)
	}
	h1, err := HashAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := HashAddr("10.96.0.10:54")
	if h1 == h2 {
		t.Fatal("different ports hash equal")
	}
	if _, err := HashAddr("[fd00::1]:443"); err != nil {
		t.Fatal(err)
	}
}

func TestHashDirSlash(t *testing.T) {
	if HashDir("/var/log") != HashDir("/var/log/") {
		t.Fatal("trailing slash changes the hash")
	}
}

func TestAddExecFile(t *testing.T) {
	m := map[AllowKey]bool{}
	AddExecFile(m, 7, "/bin/date -> /usr/bin/date")
	has := func(s string) bool { return m[AllowKey{ProfileID: 7, Hash: HashPath(s)}] }
	if !has("/bin/date -> /usr/bin/date") || !has("/bin/date -> ") {
		t.Fatal("pair or bound-name key missing")
	}
	if has("/bin/date -> /usr/bin/id") {
		t.Fatal("another file is allowed")
	}
	for _, bad := range []string{"", "/bin/date", "/bin/date -> ", " -> /bin/date"} {
		AddExecFile(m, 7, bad)
	}
	if len(m) != 2 {
		t.Fatalf("malformed pairs added keys: %d", len(m))
	}
}
