package central

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shield/hub/internal/analyze"
)

type pair struct{ cert, key string }

// writeCert creates a certificate signed by parent (self-signed when nil).
func writeCert(t *testing.T, dir, name, cn string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (pair, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	if parent == nil {
		parent, parentKey = tpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	kb, _ := x509.MarshalECPrivateKey(key)
	p := pair{filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")}
	os.WriteFile(p.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(p.key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	return p, c, key
}

func TestMTLSPush(t *testing.T) {
	dir := t.TempDir()
	ca, caCert, caKey := writeCert(t, dir, "ca", "shield-ca", true, nil, nil)
	srv, _, _ := writeCert(t, dir, "server", "central", false, caCert, caKey)
	east, _, _ := writeCert(t, dir, "east", "east", false, caCert, caKey)
	_, rogueCA, rogueKey := writeCert(t, dir, "rogue-ca", "rogue", true, nil, nil)
	rogue, _, _ := writeCert(t, dir, "rogue", "east", false, rogueCA, rogueKey)

	rcv, _ := NewReceiver(context.Background(), nil)
	ts := httptest.NewUnstartedServer(rcv.Handler())
	cfg, err := ServerTLS(ca.cert, srv.cert, srv.key)
	if err != nil {
		t.Fatal(err)
	}
	ts.TLS = cfg
	ts.StartTLS()
	defer ts.Close()

	snap := Snapshot{Summary: analyze.Summary{Pods: 7}}
	ok, _ := NewPusher(ts.URL, "east", ca.cert, east.cert, east.key)
	if err := ok.Push(context.Background(), snap); err != nil {
		t.Fatalf("valid push: %v", err)
	}
	if got, found := rcv.Get("east"); !found || got.Snapshot.Summary.Pods != 7 || got.Snapshot.Cluster != "east" {
		t.Fatalf("stored %+v", got)
	}

	// The east certificate cannot push as another cluster.
	spoof, _ := NewPusher(ts.URL, "west", ca.cert, east.cert, east.key)
	if err := spoof.Push(context.Background(), snap); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("cross-cluster push: %v", err)
	}
	// A certificate from another CA is refused in the handshake.
	bad, _ := NewPusher(ts.URL, "east", ca.cert, rogue.cert, rogue.key)
	if err := bad.Push(context.Background(), snap); err == nil {
		t.Fatal("rogue CA accepted")
	}
	// No client certificate at all.
	plain := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if _, err := plain.Post(ts.URL+"/central/v1/clusters/east/snapshot", "application/json", strings.NewReader("{}")); err == nil {
		t.Fatal("no client cert accepted")
	}
	if l := rcv.List(time.Minute); len(l) != 1 || l[0].Name != "east" {
		t.Fatalf("list %+v", l)
	}
}
