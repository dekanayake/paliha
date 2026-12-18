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
