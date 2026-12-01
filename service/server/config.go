package server

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// Security policy constants (proposal "Security architecture", slides 6-8).
// Changing one of these changes a documented guarantee.
const (
	MaxFailedAttempts = 5                // lockout after 5 consecutive failures
	LockoutDuration   = 15 * time.Minute // temporary lockout
	LoginTicketTTL    = 60 * time.Second // password step -> TOTP step
	EnrollTicketTTL   = 10 * time.Minute // password step -> first authenticator enrollment
	EmailTokenTTL     = 15 * time.Minute // email verification links
	ResetTokenTTL     = 15 * time.Minute // password reset links
	AuthRequestTTL    = 10 * time.Minute // pending /authorize request while the user signs in
	AuthCodeTTL       = 60 * time.Second // authorization code -> token exchange
	SessionMaxAge     = time.Hour        // absolute session lifetime (re-login every hour)
	SessionIdle       = 10 * time.Minute // idle timeout
	FreshMFAWindow    = 5 * time.Minute  // sensitive actions need TOTP this recent
	MaxBodyBytes      = 8 << 10          // request bodies (JSON and forms)
	RequestTimeout    = 15 * time.Second
)

// Config is read from the environment at startup. Secrets are read from
// files (paths in the environment), never from the database.
type Config struct {
	// Internal listener: mTLS only (token exchange, session checks, admin).
	Listen   string // ZEROID_LISTEN, default 127.0.0.1:8443
	TLSCert  string // ZEROID_TLS_CERT   server certificate (from zeroid-ca)
	TLSKey   string // ZEROID_TLS_KEY
	ClientCA string // ZEROID_CLIENT_CA  root CA that signs party certificates

	// Public listener: ZeroID's own sign-in pages (what users are redirected to).
	PublicListen  string // ZEROID_PUBLIC_LISTEN, default 127.0.0.1:4400
	PublicURL     string // ZEROID_PUBLIC_URL, e.g. http://127.0.0.1:4400
	PublicOrigin  string // derived from PublicURL
	PublicTLSCert string // ZEROID_PUBLIC_TLS_CERT (optional: serve HTTPS to browsers)
	PublicTLSKey  string // ZEROID_PUBLIC_TLS_KEY

	DatabaseURL   string // DATABASE_URL (least-privilege zeroid_app role)
	RedisAddr     string // REDIS_ADDR, default 127.0.0.1:6379
	RedisPassword string // REDIS_PASSWORD
	TOTPKeyring   string // ZEROID_TOTP_KEYRING  path to AES-256-GCM keyring
	CSRFKeyFile   string // ZEROID_CSRF_KEY_FILE
	Issuer        string // ZEROID_ISSUER shown in authenticator apps
}

// ConfigFromEnv loads and validates the configuration.
func ConfigFromEnv() (Config, error) {
	c := Config{
		Listen:        env("ZEROID_LISTEN", "127.0.0.1:8443"),
		TLSCert:       os.Getenv("ZEROID_TLS_CERT"),
		TLSKey:        os.Getenv("ZEROID_TLS_KEY"),
		ClientCA:      os.Getenv("ZEROID_CLIENT_CA"),
		PublicListen:  env("ZEROID_PUBLIC_LISTEN", "127.0.0.1:4400"),
		PublicURL:     strings.TrimRight(os.Getenv("ZEROID_PUBLIC_URL"), "/"),
		PublicTLSCert: os.Getenv("ZEROID_PUBLIC_TLS_CERT"),
		PublicTLSKey:  os.Getenv("ZEROID_PUBLIC_TLS_KEY"),
		DatabaseURL:   os.Getenv("DATABASE_URL"),
		RedisAddr:     env("REDIS_ADDR", "127.0.0.1:6379"),
		RedisPassword: os.Getenv("REDIS_PASSWORD"),
		TOTPKeyring:   os.Getenv("ZEROID_TOTP_KEYRING"),
		CSRFKeyFile:   os.Getenv("ZEROID_CSRF_KEY_FILE"),
		Issuer:        env("ZEROID_ISSUER", "ZeroID"),
	}
	var missing []string
	for name, v := range map[string]string{
		"DATABASE_URL": c.DatabaseURL, "ZEROID_TLS_CERT": c.TLSCert, "ZEROID_TLS_KEY": c.TLSKey,
		"ZEROID_CLIENT_CA": c.ClientCA, "ZEROID_TOTP_KEYRING": c.TOTPKeyring,
		"ZEROID_CSRF_KEY_FILE": c.CSRFKeyFile, "ZEROID_PUBLIC_URL": c.PublicURL,
	} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("missing required environment: %s", strings.Join(missing, ", "))
	}
	u, err := url.Parse(c.PublicURL)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" {
		return c, errors.New("ZEROID_PUBLIC_URL must be a bare origin like https://id.example.com")
	}
	if (c.PublicTLSCert == "") != (c.PublicTLSKey == "") {
		return c, errors.New("set both ZEROID_PUBLIC_TLS_CERT and ZEROID_PUBLIC_TLS_KEY, or neither")
	}
	switch {
	case u.Scheme == "https":
		// Served with ZEROID_PUBLIC_TLS_* or behind a TLS-terminating proxy.
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()) && c.PublicTLSCert == "":
		// Local development only: browsers treat loopback as a secure context.
	default:
		return c, errors.New("ZEROID_PUBLIC_URL must be https:// (http:// only for 127.0.0.1/localhost without TLS)")
	}
	c.PublicOrigin = u.Scheme + "://" + u.Host
	return c, nil
}

func isLoopbackHost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
