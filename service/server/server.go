// Package server is the ZeroID identity provider (Saphal — core system design).
//
// ZeroID runs two listeners:
//
// PUBLIC (browser-facing, e.g. http://127.0.0.1:4400): ZeroID's own sign-in
// pages, rendered with html/template and no JavaScript. Customer apps send
// users here (like the IRS sends users to ID.me): /authorize → login → TOTP
// (or first-time enrollment) → redirect back with a single-use code.
// Every POST needs a same-origin Origin header and a signed CSRF token, form
// fields are strictly validated, and responses carry a script-free CSP.
//
// INTERNAL (mTLS only, e.g. https://localhost:8443): server-to-server API.
//
//  1. TLS completes only for a client certificate signed by ZeroID's CA.
//  2. The certificate's fingerprint must be registered in service_parties,
//     unrevoked, and the connection must come from an allowed IP range.
//  3. Deny-by-default route table: each route names the party roles allowed.
//
// Customer apps exchange codes (/oauth/token, PKCE-bound) and check their
// sessions (/oauth/session) here; operators use /admin/*.
//
// Every authentication event is written to the append-only auth_events
// table and to the structured log.
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"os"
	"time"

	"zeroid/ratelimit"
	"zeroid/secure"
	"zeroid/store"
)

// Mailer sends the transactional emails (implemented by zeroid/smtp).
type Mailer interface {
	SendVerification(email, token, baseURL string) error
	SendPasswordReset(email, token, baseURL string) error
	SendAccountExists(email, baseURL string) error
}

// Server holds the service's dependencies.
type Server struct {
	cfg     Config
	store   *store.Store
	limiter *ratelimit.Limiter
	keys    *secure.Keyring
	csrfKey []byte
	mail    Mailer
	log     *slog.Logger
	pages   map[string]*template.Template
	now     func() time.Time
}

// New wires a server together.
func New(cfg Config, st *store.Store, lim *ratelimit.Limiter, keys *secure.Keyring, csrfKey []byte, mail Mailer, log *slog.Logger) (*Server, error) {
	pages, err := loadTemplates()
	if err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, store: st, limiter: lim, keys: keys, csrfKey: csrfKey, mail: mail, log: log, pages: pages, now: time.Now}, nil
}

// InternalHandler is the mTLS API.
func (s *Server) InternalHandler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.internalRoutes() {
		mux.Handle(rt.pattern, s.wrapInternal(rt))
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, msg("Not found."))
	})
	return s.recoverer(apiHeaders(s.partyAuth(mux)))
}

// PublicHandler serves ZeroID's sign-in pages.
func (s *Server) PublicHandler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.publicRoutes() {
		mux.Handle(rt.pattern, s.wrapPublic(rt))
	}
	mux.Handle("GET /static/", staticHandler())
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/static/icon.svg", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.renderMessage(w, r, &reqCtx{}, http.StatusNotFound, "Not found", "", "This page does not exist.")
	})
	return s.recoverer(s.pageHeaders(mux))
}

// TLSConfig builds the internal mTLS configuration.
func (s *Server) TLSConfig() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(s.cfg.TLSCert, s.cfg.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("load server certificate: %w", err)
	}
	caPEM, err := os.ReadFile(s.cfg.ClientCA)
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("client CA file contains no certificates")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		// No certificate from our CA, no connection. Being "inside the
		// network" grants nothing.
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
	}, nil
}

func (s *Server) httpServer(addr string, h http.Handler, tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
}

// ListenAndServe runs both listeners until ctx is cancelled or one fails.
func (s *Server) ListenAndServe(ctx context.Context) error {
	mtls, err := s.TLSConfig()
	if err != nil {
		return err
	}
	internal := s.httpServer(s.cfg.Listen, s.InternalHandler(), mtls)

	var publicTLS *tls.Config
	if s.cfg.PublicTLSCert != "" {
		cert, err := tls.LoadX509KeyPair(s.cfg.PublicTLSCert, s.cfg.PublicTLSKey)
		if err != nil {
			return fmt.Errorf("load public certificate: %w", err)
		}
		publicTLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}
	public := s.httpServer(s.cfg.PublicListen, s.PublicHandler(), publicTLS)

	errc := make(chan error, 2)
	go func() { errc <- fmt.Errorf("internal listener: %w", internal.ListenAndServeTLS("", "")) }()
	go func() {
		if publicTLS != nil {
			errc <- fmt.Errorf("public listener: %w", public.ListenAndServeTLS("", ""))
		} else {
			errc <- fmt.Errorf("public listener: %w", public.ListenAndServe())
		}
	}()
	s.log.Info("zeroid listening", "internal_mtls", s.cfg.Listen, "public", s.cfg.PublicListen, "public_url", s.cfg.PublicURL)

	go s.housekeeping(ctx)

	select {
	case err = <-errc:
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = public.Shutdown(shutdownCtx)
	_ = internal.Shutdown(shutdownCtx)
	return err
}

// housekeeping deletes expired single-use rows every 10 minutes.
func (s *Server) housekeeping(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.store.DeleteExpiredTokens(ctx); err != nil {
				s.log.Warn("housekeeping tokens", "err", err)
			}
			if err := s.store.DeleteExpiredOAuth(ctx); err != nil {
				s.log.Warn("housekeeping oauth", "err", err)
			}
		}
	}
}
