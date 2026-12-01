// Command zeroid-admin is the operator tool for ZeroID.
//
//	zeroid-admin gen-keys -dir secrets
//	    Creates the AES-256-GCM TOTP keyring and the CSRF signing key (0600).
//
//	ADMIN_DATABASE_URL=... zeroid-admin party add -name portal -role portal -cert certs/portal.crt -cidr 127.0.0.1/32,::1/128
//	ADMIN_DATABASE_URL=... zeroid-admin party redirects -name portal -uri http://localhost:3000/auth/callback
//	ADMIN_DATABASE_URL=... zeroid-admin party revoke -name portal
//	ADMIN_DATABASE_URL=... zeroid-admin party list
//	    Manage the registry that maps mTLS client certificates to parties.
//	    Uses the database OWNER connection: the service's own role can only
//	    read the registry, so a compromised service cannot trust new parties.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zeroid/pki"
	"zeroid/server"
	"zeroid/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "gen-keys":
		err = cmdGenKeys(os.Args[2:])
	case "party":
		if len(os.Args) < 3 {
			usage()
		}
		err = cmdParty(os.Args[2], os.Args[3:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "zeroid-admin:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  zeroid-admin gen-keys -dir DIR
  zeroid-admin party add    -name NAME -role portal|admin -cert CERT.pem -cidr CIDR[,CIDR]
  zeroid-admin party redirects -name NAME -uri URI[,URI]   (exact OAuth redirect URIs)
  zeroid-admin party revoke -name NAME
  zeroid-admin party restore -name NAME
  zeroid-admin party list

party commands need ADMIN_DATABASE_URL (database owner connection).`)
	os.Exit(2)
}

func cmdGenKeys(args []string) error {
	fs := flag.NewFlagSet("gen-keys", flag.ExitOnError)
	dir := fs.String("dir", "secrets", "output directory")
	_ = fs.Parse(args)
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	totp, err := randomKey()
	if err != nil {
		return err
	}
	csrf, err := randomKey()
	if err != nil {
		return err
	}
	keyring := "# ZeroID TOTP secret keyring: <version> <base64 AES-256 key>\n" +
		"# To rotate, append a line with a higher version. Never delete a version\n" +
		"# while secrets encrypted with it still exist.\n" +
		"1 " + totp + "\n"
	if err := pki.WriteFile(filepath.Join(*dir, "totp.keys"), []byte(keyring), 0o600); err != nil {
		return err
	}
	if err := pki.WriteFile(filepath.Join(*dir, "csrf.key"), []byte(csrf+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Printf("wrote %s and %s (mode 0600). Keep them out of git and out of the database.\n",
		filepath.Join(*dir, "totp.keys"), filepath.Join(*dir, "csrf.key"))
	return nil
}

func randomKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func cmdParty(sub string, args []string) error {
	url := os.Getenv("ADMIN_DATABASE_URL")
	if url == "" {
		return fmt.Errorf("ADMIN_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s, err := store.New(ctx, url)
	if err != nil {
		return err
	}
	defer s.Close()

	switch sub {
	case "add":
		fs := flag.NewFlagSet("party add", flag.ExitOnError)
		name := fs.String("name", "", "party name")
		role := fs.String("role", "", "portal or admin")
		certPath := fs.String("cert", "", "client certificate (PEM)")
		cidrs := fs.String("cidr", "", "comma-separated allowed source ranges")
		_ = fs.Parse(args)
		if *name == "" || *certPath == "" || (*role != "portal" && *role != "admin") {
			return fmt.Errorf("-name, -cert and -role portal|admin are required")
		}
		cert, err := pki.LoadCertificate(*certPath)
		if err != nil {
			return err
		}
		var prefixes []netip.Prefix
		for _, c := range strings.Split(*cidrs, ",") {
			if c = strings.TrimSpace(c); c == "" {
				continue
			}
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return fmt.Errorf("bad CIDR %q: %w", c, err)
			}
			prefixes = append(prefixes, p.Masked())
		}
		if len(prefixes) == 0 {
			return fmt.Errorf("at least one -cidr is required (IP allowlist)")
		}
		p, err := s.AddParty(ctx, *name, *role, pki.Fingerprint(cert), prefixes)
		if err != nil {
			return err
		}
		fmt.Printf("registered party %q role=%s cidrs=%v\n  cert fingerprint: %s\n", p.Name, p.Role, p.AllowedCIDRs, hex.EncodeToString(p.CertSHA256))
	case "redirects":
		fs := flag.NewFlagSet("party redirects", flag.ExitOnError)
		name := fs.String("name", "", "party name")
		uris := fs.String("uri", "", "comma-separated exact redirect URIs")
		_ = fs.Parse(args)
		var list []string
		for _, u := range strings.Split(*uris, ",") {
			if u = strings.TrimSpace(u); u == "" {
				continue
			}
			if err := server.ValidateRegisteredRedirectURI(u); err != nil {
				return fmt.Errorf("%q: %w", u, err)
			}
			list = append(list, u)
		}
		if *name == "" || len(list) == 0 {
			return fmt.Errorf("-name and at least one -uri are required")
		}
		if err := s.SetRedirectURIs(ctx, *name, list); err != nil {
			return fmt.Errorf("set redirects for %q: %w", *name, err)
		}
		fmt.Printf("party %q may now receive authorization codes at: %v\n", *name, list)
	case "revoke":
		fs := flag.NewFlagSet("party revoke", flag.ExitOnError)
		name := fs.String("name", "", "party name")
		_ = fs.Parse(args)
		if err := s.RevokeParty(ctx, *name); err != nil {
			return fmt.Errorf("revoke %q: %w", *name, err)
		}
		fmt.Printf("revoked party %q: its certificate is refused from the next request on\n", *name)
	case "restore":
		fs := flag.NewFlagSet("party restore", flag.ExitOnError)
		name := fs.String("name", "", "party name")
		_ = fs.Parse(args)
		if err := s.RestoreParty(ctx, *name); err != nil {
			return fmt.Errorf("restore %q: %w", *name, err)
		}
		fmt.Printf("restored party %q: its certificate is accepted again\n", *name)
	case "list":
		parties, err := s.ListParties(ctx)
		if err != nil {
			return err
		}
		for _, p := range parties {
			status := "active"
			if p.RevokedAt != nil {
				status = "revoked " + p.RevokedAt.Format(time.RFC3339)
			}
			fmt.Printf("%-16s %-7s %-34s %s  %s  redirects=%v\n", p.Name, p.Role, fmt.Sprint(p.AllowedCIDRs), hex.EncodeToString(p.CertSHA256)[:16]+"…", status, p.RedirectURIs)
		}
	default:
		usage()
	}
	return nil
}
