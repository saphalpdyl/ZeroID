package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"zeroid/pki"
	"zeroid/ratelimit"
	"zeroid/store"
)

type ctxKey int

const partyKey ctxKey = 1

// Party roles (service_parties.role).
const (
	RolePortal = "portal" // a customer app (OAuth client / relying party)
	RoleAdmin  = "admin"  // operator tooling
)

// reqCtx carries per-request facts established by the middleware.
type reqCtx struct {
	party store.Party // internal listener only
	ip    string
	ua    string
	sess  *store.Session // ZeroID session (public) when the route needs one
}

// ---------------------------------------------------------------------------
// Internal (mTLS) listener
// ---------------------------------------------------------------------------

// internalRoute is one entry of the internal deny-by-default route table.
type internalRoute struct {
	pattern string
	roles   []string
	h       func(w http.ResponseWriter, r *http.Request, rc *reqCtx)
}

// partyAuth maps the verified client certificate to a registered party and
// enforces the party's IP allowlist. Runs before any routing.
func (s *Server) partyAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connIP := remoteIP(r)
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeJSON(w, http.StatusUnauthorized, msg("Client certificate required."))
			return
		}
		cert := r.TLS.PeerCertificates[0]
		party, err := s.store.GetActivePartyByCert(r.Context(), pki.Fingerprint(cert))
		if err != nil {
			reason := "unregistered_or_revoked_certificate"
			if !errors.Is(err, store.ErrNotFound) {
				reason = "registry_unavailable"
				s.log.Error("party lookup failed", "err", err)
			}
			s.auditService(r.Context(), connIP, r.UserAgent(), reason, cert.Subject.CommonName, pki.FingerprintHex(cert))
			writeJSON(w, http.StatusForbidden, msg("Service not authorised."))
			return
		}
		ip, err := netip.ParseAddr(connIP)
		if err != nil || !party.Allows(ip) {
			s.auditService(r.Context(), connIP, r.UserAgent(), "ip_not_allowlisted", party.Name, pki.FingerprintHex(cert))
			writeJSON(w, http.StatusForbidden, msg("Service not authorised from this address."))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), partyKey, party)))
	})
}

func (s *Server) wrapInternal(rt internalRoute) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), RequestTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		party, _ := ctx.Value(partyKey).(store.Party)
		if !slices.Contains(rt.roles, party.Role) {
			s.auditService(ctx, remoteIP(r), r.UserAgent(), "role_not_permitted:"+rt.pattern, party.Name, "")
			writeJSON(w, http.StatusForbidden, msg("Not permitted for this service."))
			return
		}
		rt.h(w, r, &reqCtx{party: party, ip: s.relayedIP(r, party), ua: truncate(r.UserAgent(), 512)})
	})
}

// relayedIP: a customer app may tell ZeroID its end user's IP (for the audit
// log) in X-ZeroID-Client-IP. Only a registered portal party is trusted to
// make that claim; anyone else is identified by the connection's IP.
func (s *Server) relayedIP(r *http.Request, p store.Party) string {
	if p.Role == RolePortal {
		if h := r.Header.Get("X-ZeroID-Client-IP"); h != "" {
			if ip, err := netip.ParseAddr(strings.TrimSpace(h)); err == nil {
				return ip.Unmap().String()
			}
		}
	}
	return remoteIP(r)
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String()
	}
	return host
}

// decodeJSON strictly parses a small JSON object into dst: correct content
// type, size limit, no unknown fields, no trailing data.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, msg("JSON required."))
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeJSON(w, http.StatusRequestEntityTooLarge, msg("Request too large."))
		} else {
			writeJSON(w, http.StatusBadRequest, msg("Malformed request."))
		}
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, msg("Malformed request."))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func msg(m string) map[string]string { return map[string]string{"message": m} }

// jsonError logs the real error and returns a generic message.
func (s *Server) jsonError(w http.ResponseWriter, where string, err error) {
	s.log.Error("internal error", "where", where, "err", err)
	writeJSON(w, http.StatusInternalServerError, msg("Something went wrong."))
}

func apiHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------------------
// Shared: rate limiting, audit log, panics
// ---------------------------------------------------------------------------

// Rate-limit rules.
var (
	ruleGlobalIP   = ratelimit.Rule{Name: "global-ip", Limit: 300, Window: time.Minute}
	ruleRegisterIP = ratelimit.Rule{Name: "register-ip", Limit: 10, Window: time.Hour}
	ruleLoginIP    = ratelimit.Rule{Name: "login-ip", Limit: 30, Window: 10 * time.Minute}
	ruleLoginAcct  = ratelimit.Rule{Name: "login-acct", Limit: 10, Window: 10 * time.Minute}
	ruleMFAIP      = ratelimit.Rule{Name: "mfa-ip", Limit: 30, Window: 10 * time.Minute}
	ruleMFAUser    = ratelimit.Rule{Name: "mfa-user", Limit: 10, Window: 10 * time.Minute}
	ruleEnrollUser = ratelimit.Rule{Name: "enroll-user", Limit: 10, Window: 10 * time.Minute}
	ruleEmailIP    = ratelimit.Rule{Name: "email-ip", Limit: 10, Window: time.Hour}
	ruleEmailAcct  = ratelimit.Rule{Name: "email-acct", Limit: 3, Window: 15 * time.Minute}
	ruleTokenIP    = ratelimit.Rule{Name: "token-ip", Limit: 20, Window: 10 * time.Minute}
	ruleAuthorize  = ratelimit.Rule{Name: "authorize-ip", Limit: 30, Window: 10 * time.Minute}
	ruleSensitive  = ratelimit.Rule{Name: "sensitive-user", Limit: 10, Window: 10 * time.Minute}
	ruleExchange   = ratelimit.Rule{Name: "token-exchange", Limit: 120, Window: time.Minute}
)

// errLimited is returned by limit when a rule is exceeded.
type errLimited struct{ retryAfter time.Duration }

func (e errLimited) Error() string {
	return fmt.Sprintf("Too many attempts. Try again in %s.", humanDuration(e.retryAfter))
}

// limit counts one hit. It returns errLimited when the rule is exceeded and
// another error when Redis is unreachable (callers fail CLOSED).
func (s *Server) limit(ctx context.Context, rc *reqCtx, path string, rule ratelimit.Rule, subject, email string) error {
	res, err := s.limiter.Allow(ctx, rule, subject)
	if err != nil {
		s.log.Error("rate limiter unavailable; failing closed", "err", err)
		return err
	}
	if res.Allowed {
		return nil
	}
	s.log.Warn("rate_limited", "rule", rule.Name, "ip", rc.ip, "count", res.Count)
	if res.FirstDenied { // one audit row per breach window, not per flood request
		_ = s.audit(ctx, rc, store.Event{Type: store.EventRateLimited, Email: email, Success: false,
			Detail: map[string]any{"rule": rule.Name, "path": path}})
	}
	return errLimited{res.RetryAfter}
}

// allowQuiet counts a hit without any response (for side effects such as
// emails, where the caller answers the same way regardless).
func (s *Server) allowQuiet(ctx context.Context, rule ratelimit.Rule, subject string) bool {
	res, err := s.limiter.Allow(ctx, rule, subject)
	return err == nil && res.Allowed
}

// audit writes one event to the append-only audit table and the structured
// log. Callers that GRANT access must check the error and refuse to grant if
// the event could not be recorded ("verbose auth logs 100% of the time").
func (s *Server) audit(ctx context.Context, rc *reqCtx, e store.Event) error {
	e.IP, e.UserAgent = rc.ip, rc.ua
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if e.Email == "" && e.UserID != "" { // make every event searchable by account
		if u, err := s.store.GetUserByID(wctx, e.UserID); err == nil {
			e.Email = u.Email
		}
	}
	attrs := []any{"event", string(e.Type), "success", e.Success, "user_id", e.UserID, "email", e.Email,
		"ip", e.IP, "party", rc.party.Name}
	for k, v := range e.Detail {
		attrs = append(attrs, "detail."+k, v)
	}
	level := slog.LevelInfo
	if !e.Success {
		level = slog.LevelWarn
	}
	s.log.Log(ctx, level, "auth_event", attrs...)
	if err := s.store.LogEvent(wctx, e); err != nil {
		s.log.Error("AUDIT WRITE FAILED", "err", err, "event", string(e.Type))
		return err
	}
	return nil
}

// auditService records a rejected service-to-service call.
func (s *Server) auditService(ctx context.Context, ip, ua, reason, subject, fingerprint string) {
	detail := map[string]any{"reason": reason, "subject": truncate(subject, 64)}
	if fingerprint != "" {
		detail["cert_sha256_prefix"] = fingerprint[:16]
	}
	_ = s.audit(ctx, &reqCtx{ip: ip, ua: truncate(ua, 512)}, store.Event{Type: store.EventServiceAuth, Success: false, Detail: detail})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.Error("panic", "value", fmt.Sprint(v), "path", r.URL.Path)
				http.Error(w, "Something went wrong.", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func humanDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d seconds", int(d.Seconds()+0.5))
	}
	return fmt.Sprintf("%d minutes", int(d.Minutes()+0.5))
}
