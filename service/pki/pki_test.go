package pki

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const pass = "a-long-test-passphrase"

func TestCAIssueAndVerify(t *testing.T) {
	dir := t.TempDir()
	if _, err := InitCA(dir, "Test Root", []byte("short"), time.Hour); err == nil {
		t.Fatal("short passphrase accepted")
	}
	root, err := InitCA(dir, "Test Root", []byte(pass), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InitCA(dir, "Again", []byte(pass), time.Hour); err == nil {
		t.Fatal("existing CA overwritten")
	}
	if info, _ := os.Stat(filepath.Join(dir, RootKeyFile)); info.Mode().Perm() != 0o600 {
		t.Fatalf("root key mode %v", info.Mode().Perm())
	}
	if _, err := LoadCA(dir, []byte("wrong-passphrase-123")); err == nil {
		t.Fatal("wrong passphrase unlocked the CA")
	}
	ca, err := LoadCA(dir, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	srvPEM, srvKey, _, err := ca.Issue(IssueRequest{Kind: KindServer, Name: "zeroid", DNSNames: []string{"localhost"}, IPs: []net.IP{net.ParseIP("127.0.0.1")}, Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	cliPEM, cliKey, cli, err := ca.Issue(IssueRequest{Kind: KindClient, Name: "portal", Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := cli.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("client cert does not chain: %v", err)
	}
	if _, err := cli.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("client cert must not be usable as a server cert")
	}
	if _, err := tls.X509KeyPair(srvPEM, srvKey); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(cliPEM, cliKey); err != nil {
		t.Fatal(err)
	}
	if len(Fingerprint(cli)) != 32 {
		t.Fatal("fingerprint must be SHA-256")
	}
}

func TestTamperedCAKeyRejected(t *testing.T) {
	dir := t.TempDir()
	if _, err := InitCA(dir, "Test Root", []byte(pass), time.Hour); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, RootKeyFile)
	raw, _ := os.ReadFile(p)
	// Flip a byte in the KDF memory header: authenticated as AAD.
	for i := range raw {
		if raw[i] == 'M' && raw[i+1] == ':' {
			raw[i+3] = '9'
			break
		}
	}
	_ = os.WriteFile(p, raw, 0o600)
	if _, err := LoadCA(dir, []byte(pass)); err == nil {
		t.Fatal("tampered key file accepted")
	}
}
