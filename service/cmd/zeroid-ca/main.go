// Command zeroid-ca is ZeroID's private certificate authority.
//
// It is a separate program from the identity service on purpose (slide 9:
// "Isolated CA on separate infrastructure"). In production it runs on an
// offline/isolated machine; the identity service and the portal only ever
// receive the root certificate and their own leaf certificate + key.
//
//	ZEROID_CA_PASSPHRASE=... zeroid-ca init  -dir ca
//	ZEROID_CA_PASSPHRASE=... zeroid-ca issue -dir ca -kind server -name zeroid -dns localhost -ip 127.0.0.1 -out certs/zeroid
//	ZEROID_CA_PASSPHRASE=... zeroid-ca issue -dir ca -kind client -name portal -out certs/portal
//	zeroid-ca fingerprint certs/portal.crt
//
// The passphrase is read from ZEROID_CA_PASSPHRASE so it never appears in
// shell history or the process list.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zeroid/pki"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "issue":
		err = cmdIssue(os.Args[2:])
	case "fingerprint":
		err = cmdFingerprint(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "zeroid-ca:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  zeroid-ca init        -dir DIR [-cn NAME] [-years N]
  zeroid-ca issue       -dir DIR -kind server|client -name NAME [-dns a,b] [-ip a,b] [-days N] -out PREFIX
  zeroid-ca fingerprint CERT.pem

ZEROID_CA_PASSPHRASE (16+ chars) must be set for init and issue.`)
	os.Exit(2)
}

func passphrase() ([]byte, error) {
	p := os.Getenv("ZEROID_CA_PASSPHRASE")
	if p == "" {
		return nil, fmt.Errorf("ZEROID_CA_PASSPHRASE is not set")
	}
	return []byte(p), nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", "ca", "CA directory")
	cn := fs.String("cn", "ZeroID Private Root CA", "root common name")
	years := fs.Int("years", 5, "root validity in years")
	_ = fs.Parse(args)
	pass, err := passphrase()
	if err != nil {
		return err
	}
	cert, err := pki.InitCA(*dir, *cn, pass, time.Duration(*years)*365*24*time.Hour)
	if err != nil {
		return err
	}
	fmt.Printf("root CA created in %s\n  subject:     %s\n  expires:     %s\n  fingerprint: %s\n",
		*dir, cert.Subject.CommonName, cert.NotAfter.Format(time.RFC3339), pki.FingerprintHex(cert))
	fmt.Printf("Distribute only %s. Keep %s on the CA machine.\n",
		filepath.Join(*dir, pki.RootCertFile), filepath.Join(*dir, pki.RootKeyFile))
	return nil
}

func cmdIssue(args []string) error {
	fs := flag.NewFlagSet("issue", flag.ExitOnError)
	dir := fs.String("dir", "ca", "CA directory")
	kind := fs.String("kind", "", "server or client")
	name := fs.String("name", "", "common name (party name for clients)")
	dns := fs.String("dns", "", "comma-separated DNS SANs (server)")
	ips := fs.String("ip", "", "comma-separated IP SANs (server)")
	days := fs.Int("days", 90, "validity in days")
	out := fs.String("out", "", "output prefix: writes PREFIX.crt and PREFIX.key")
	_ = fs.Parse(args)
	if *out == "" || *name == "" {
		return fmt.Errorf("-name and -out are required")
	}
	pass, err := passphrase()
	if err != nil {
		return err
	}
	ca, err := pki.LoadCA(*dir, pass)
	if err != nil {
		return err
	}
	req := pki.IssueRequest{Kind: pki.Kind(*kind), Name: *name, Validity: time.Duration(*days) * 24 * time.Hour}
	for _, d := range splitList(*dns) {
		req.DNSNames = append(req.DNSNames, d)
	}
	for _, s := range splitList(*ips) {
		ip := net.ParseIP(s)
		if ip == nil {
			return fmt.Errorf("bad IP %q", s)
		}
		req.IPs = append(req.IPs, ip)
	}
	certPEM, keyPEM, cert, err := ca.Issue(req)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o700); err != nil {
		return err
	}
	if err := pki.WriteFile(*out+".key", keyPEM, 0o600); err != nil {
		return err
	}
	if err := pki.WriteFile(*out+".crt", certPEM, 0o644); err != nil {
		return err
	}
	fmt.Printf("issued %s certificate %q\n  cert:        %s.crt\n  key:         %s.key\n  expires:     %s\n  fingerprint: %s\n",
		*kind, *name, *out, *out, cert.NotAfter.Format(time.RFC3339), pki.FingerprintHex(cert))
	if req.Kind == pki.KindClient {
		fmt.Printf("Register it before use:  zeroid-admin party add -name %s -role <portal|admin> -cert %s.crt -cidr 127.0.0.1/32\n", *name, *out)
	}
	return nil
}

func cmdFingerprint(args []string) error {
	if len(args) != 1 {
		usage()
	}
	cert, err := pki.LoadCertificate(args[0])
	if err != nil {
		return err
	}
	fmt.Println(pki.FingerprintHex(cert))
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
