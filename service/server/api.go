package server

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"zeroid/secure"
	"zeroid/store"
	"zeroid/validation"
)

// ---------------------------------------------------------------------------
// OAuth endpoints for customer apps (internal listener, mTLS, role portal)
// ---------------------------------------------------------------------------

type tokenReq struct {
	GrantType    string `json:"grant_type"`
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	CodeVerifier string `json:"code_verifier"`
}

// POST /oauth/token — exchanges a single-use authorization code for a
// server-side session that belongs to the calling application. The client
// is authenticated by its mTLS certificate (no client secret to leak), and
// the code is bound to that client, its redirect URI and its PKCE verifier.
func (s *Server) handleToken(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req tokenReq
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleExchange, rc.party.Name, ""); err != nil {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "slow_down"})
		return
	}
	invalid := func(reason string) {
		_ = s.audit(ctx, rc, store.Event{Type: store.EventOAuthToken, Success: false,
			Detail: map[string]any{"reason": reason, "client_id": rc.party.Name}})
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
	}
	if req.GrantType != "authorization_code" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	if validation.Token(req.Code) != nil {
		invalid("malformed_code")
		return
	}
	codeHash := secure.HashToken(req.Code)
	code, err := s.store.ConsumeAuthCode(ctx, codeHash, rc.party.Name)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.jsonError(w, "consume code", err)
			return
		}
		// A replayed code means it leaked: kill whatever it produced.
		if userID, err := s.store.RevokeReplayedCode(ctx, codeHash); err == nil && userID != "" {
			_ = s.audit(ctx, rc, store.Event{UserID: userID, Type: store.EventSessionRevoked, Success: true,
				Detail: map[string]any{"reason": "authorization_code_replayed", "client_id": rc.party.Name}})
		}
		invalid("invalid_expired_or_reused_code")
		return
	}
	if req.RedirectURI != code.RedirectURI {
		invalid("redirect_uri_mismatch")
		return
	}
	if !VerifyPKCE(req.CodeVerifier, code.CodeChallenge) {
		invalid("pkce_failed")
		return
	}
	u, err := s.store.GetUserByID(ctx, code.UserID)
	if err != nil {
		s.jsonError(w, "token user", err)
		return
	}
	if u.IsLocked(s.now()) {
		invalid("account_locked")
		return
	}
	raw, hash, err := secure.NewToken()
	if err != nil {
		s.jsonError(w, "token", err)
		return
	}
	if err := s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventOAuthToken, Success: true,
		Detail: map[string]any{"client_id": rc.party.Name}}); err != nil {
		s.jsonError(w, "audit token", err)
		return
	}
	sess, err := s.store.CreateScopedSession(ctx, u.ID, rc.party.Name, hash, SessionMaxAge, code.MFAAt, rc.ip, rc.ua)
	if err != nil {
		s.jsonError(w, "client session", err)
		return
	}
	_ = s.store.AttachCodeSession(ctx, code.ID, sess.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"session_token": raw, // opaque; ZeroID stores only its SHA-256
		"token_type":    "zeroid_session",
		"expires_in":    int(SessionMaxAge.Seconds()),
		"user":          map[string]any{"email": u.Email, "email_verified": u.EmailVerifiedAt != nil},
	})
}

type eventJSON struct {
	Type    string  `json:"type"`
	Success bool    `json:"success"`
	IP      *string `json:"ip"`
	At      string  `json:"at"`
}

// clientSession validates the X-ZeroID-Session header for the calling app.
func (s *Server) clientSession(w http.ResponseWriter, r *http.Request, rc *reqCtx) (*store.Session, []byte, bool) {
	raw := r.Header.Get("X-ZeroID-Session")
	if validation.Token(raw) != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no_session"})
		return nil, nil, false
	}
	hash := secure.HashToken(raw)
	sess, err := s.store.ValidateScopedSession(r.Context(), hash, rc.party.Name, SessionIdle)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.jsonError(w, "client session", err)
			return nil, nil, false
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "session_expired"})
		return nil, nil, false
	}
	return &sess, hash, true
}

// GET /oauth/session — the app checks its session on every request (idle
// and absolute expiry, revocation all enforced here) and gets the user's
// details. Never returns secrets, hashes or other sessions' identifiers.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	sess, _, ok := s.clientSession(w, r, rc)
	if !ok {
		return
	}
	ctx := r.Context()
	u, err := s.store.GetUserByID(ctx, sess.UserID)
	if err != nil {
		s.jsonError(w, "session user", err)
		return
	}
	events, err := s.store.RecentEvents(ctx, u.ID, 10)
	if err != nil {
		s.jsonError(w, "session events", err)
		return
	}
	codes, err := s.store.ListUnusedRecoveryCodes(ctx, u.ID)
	if err != nil {
		s.jsonError(w, "session codes", err)
		return
	}
	out := make([]eventJSON, 0, len(events))
	for _, e := range events {
		ej := eventJSON{Type: string(e.Type), Success: e.Success, At: e.CreatedAt.UTC().Format(time.RFC3339)}
		if e.IP != "" {
			ip := e.IP
			ej.IP = &ip
		}
		out = append(out, ej)
	}
	session := map[string]any{
		"startedAt":          sess.CreatedAt.UTC().Format(time.RFC3339),
		"expiresAt":          sess.ExpiresAt.UTC().Format(time.RFC3339),
		"lastSeenAt":         sess.LastSeenAt.UTC().Format(time.RFC3339),
		"idleTimeoutSeconds": int(SessionIdle.Seconds()),
	}
	if sess.MFAAt != nil {
		session["mfaAt"] = sess.MFAAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"email":                  u.Email,
		"emailVerified":          u.EmailVerifiedAt != nil,
		"mfaEnrolled":            true, // a session cannot exist without it
		"recoveryCodesRemaining": len(codes),
		"accountUrl":             s.cfg.PublicURL + "/account",
		"session":                session,
		"recentEvents":           out,
	})
}

// POST /oauth/session/revoke — the app's logout. Idempotent.
func (s *Server) handleSessionRevoke(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	raw := r.Header.Get("X-ZeroID-Session")
	if validation.Token(raw) == nil {
		if userID, err := s.store.RevokeScopedSession(r.Context(), secure.HashToken(raw), rc.party.Name); err == nil {
			_ = s.audit(r.Context(), rc, store.Event{UserID: userID, Type: store.EventLogout, Success: true,
				Detail: map[string]any{"scope": "client", "client_id": rc.party.Name}})
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	if err := s.store.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "db_unavailable"})
		return
	}
	if err := s.limiter.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "redis_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "party": rc.party.Name})
}

// ---------------------------------------------------------------------------
// Admin endpoints (admin certificate + allowlisted IP)
// ---------------------------------------------------------------------------

// GET /admin/events?limit=N
func (s *Server) handleAdminEvents(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			writeJSON(w, http.StatusBadRequest, msg("limit must be 1-500"))
			return
		}
		limit = n
	}
	events, err := s.store.AllRecentEvents(r.Context(), limit)
	if err != nil {
		s.jsonError(w, "admin events", err)
		return
	}
	type adminEvent struct {
		UserID    string         `json:"userId,omitempty"`
		Email     string         `json:"email,omitempty"`
		Type      string         `json:"type"`
		Success   bool           `json:"success"`
		IP        string         `json:"ip,omitempty"`
		UserAgent string         `json:"userAgent,omitempty"`
		Detail    map[string]any `json:"detail,omitempty"`
		At        string         `json:"at"`
	}
	out := make([]adminEvent, 0, len(events))
	for _, e := range events {
		out = append(out, adminEvent{e.UserID, e.Email, string(e.Type), e.Success, e.IP, e.UserAgent, e.Detail, e.CreatedAt.UTC().Format(time.RFC3339)})
	}
	_ = s.audit(r.Context(), rc, store.Event{Type: store.EventAdminAction, Success: true,
		Detail: map[string]any{"action": "list_events", "party": rc.party.Name, "limit": limit}})
	writeJSON(w, http.StatusOK, map[string]any{"events": out})
}

type emailReq struct {
	Email string `json:"email"`
}

// POST /admin/users/unlock {"email": ...}
func (s *Server) handleAdminUnlock(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	s.adminUserAction(w, r, rc, "unlock", func(u store.User) (map[string]any, error) {
		if err := s.store.UnlockUser(r.Context(), u.ID); err != nil {
			return nil, err
		}
		_ = s.limiter.Reset(r.Context(), ruleLoginAcct, u.Email)
		return map[string]any{"message": "Account unlocked."}, nil
	})
}

// POST /admin/users/revoke-sessions {"email": ...}
func (s *Server) handleAdminRevokeSessions(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	s.adminUserAction(w, r, rc, "revoke_sessions", func(u store.User) (map[string]any, error) {
		n, err := s.store.RevokeAllSessions(r.Context(), u.ID)
		if err != nil {
			return nil, err
		}
		_ = s.audit(r.Context(), rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventSessionRevoked, Success: true,
			Detail: map[string]any{"scope": "all", "by": "admin:" + rc.party.Name, "count": n}})
		return map[string]any{"message": "Sessions revoked.", "revoked": n}, nil
	})
}

func (s *Server) adminUserAction(w http.ResponseWriter, r *http.Request, rc *reqCtx, action string, f func(store.User) (map[string]any, error)) {
	var req emailReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if validation.Email(req.Email) != nil {
		writeJSON(w, http.StatusBadRequest, msg("valid email required"))
		return
	}
	u, err := s.store.GetUserByEmail(r.Context(), req.Email)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, msg("no such user"))
		return
	}
	if err != nil {
		s.jsonError(w, "admin lookup", err)
		return
	}
	resp, err := f(u)
	if err != nil {
		s.jsonError(w, "admin "+action, err)
		return
	}
	_ = s.audit(r.Context(), rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventAdminAction, Success: true,
		Detail: map[string]any{"action": action, "party": rc.party.Name}})
	writeJSON(w, http.StatusOK, resp)
}
