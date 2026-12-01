package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"time"

	"rsc.io/qr"

	"zeroid/secure"
	"zeroid/store"
	"zeroid/validation"
)

// ---------------------------------------------------------------------------
// /authorize — a customer app sends the user here
// ---------------------------------------------------------------------------

// GET /authorize?response_type=code&client_id=..&redirect_uri=..&state=..
//
//	&code_challenge=..&code_challenge_method=S256
//
// The client and redirect URI are checked against the registry BEFORE any
// redirect: an unknown client or unregistered redirect URI gets an error
// page, never a redirect (no open redirector, no code leakage).
func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleAuthorize, rc.ip, ""); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	q := r.URL.Query()
	for k, v := range q {
		if !slices.Contains([]string{"response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "scope"}, k) || len(v) != 1 {
			s.renderMessage(w, r, rc, http.StatusBadRequest, "Invalid sign-in request", "", "The application sent an invalid sign-in request.")
			return
		}
	}
	clientID, redirectURI := q.Get("client_id"), q.Get("redirect_uri")
	client, err := s.store.GetActivePartyByName(ctx, clientID)
	if err != nil || client.Role != RolePortal || !slices.Contains(client.RedirectURIs, redirectURI) {
		_ = s.audit(ctx, rc, store.Event{Type: store.EventOAuthAuthorize, Success: false,
			Detail: map[string]any{"reason": "unknown_client_or_redirect", "client_id": truncate(clientID, 64)}})
		s.renderMessage(w, r, rc, http.StatusBadRequest, "Invalid sign-in request", "", "This application is not registered with ZeroID, or it asked to send you somewhere it is not allowed to.")
		return
	}
	// From here on, errors go back to the (verified) client.
	state := q.Get("state")
	if !validState(state) {
		s.renderMessage(w, r, rc, http.StatusBadRequest, "Invalid sign-in request", "", "The application sent an invalid sign-in request (state).")
		return
	}
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || !validChallenge(q.Get("code_challenge")) {
		redirectWithError(w, r, redirectURI, state, "invalid_request")
		return
	}
	raw, hash, err := secure.NewToken()
	if err == nil {
		err = s.store.CreateAuthRequest(ctx, hash, client.Name, redirectURI, state, q.Get("code_challenge"), AuthRequestTTL)
	}
	if err != nil {
		s.pageError(w, r, rc, "authorize", err)
		return
	}
	setLaxCookie(w, authReqCookie, raw, AuthRequestTTL)
	_ = s.audit(ctx, rc, store.Event{Type: store.EventOAuthAuthorize, Success: true,
		Detail: map[string]any{"stage": "request", "client_id": client.Name}})
	// Hard 2FA: every sign-in for an application asks for password + TOTP.
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// GET /authorize/cancel — the user declines; tell the application.
func (s *Server) handleAuthorizeCancel(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	ar := s.pendingAuthRequest(r)
	if ar == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	_ = s.store.DeleteAuthRequest(r.Context(), ar.ID)
	clearCookie(w, authReqCookie)
	redirectWithError(w, r, ar.RedirectURI, ar.State, "access_denied")
}

func validState(s string) bool {
	if len(s) < 8 || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~') {
			return false
		}
	}
	return true
}

// validChallenge: base64url(SHA-256(verifier)) without padding = 43 chars.
func validChallenge(c string) bool {
	b, err := base64.RawURLEncoding.DecodeString(c)
	return err == nil && len(c) == 43 && len(b) == 32
}

// VerifyPKCE checks an RFC 7636 S256 code_verifier against the challenge.
func VerifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || !validVerifierChars(verifier) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge)) == 1
}

func validVerifierChars(v string) bool {
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~') {
			return false
		}
	}
	return true
}

// ValidateRegisteredRedirectURI is used when registering a client: absolute
// https URL (http only for loopback), no fragment, no credentials.
func ValidateRegisteredRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || len(raw) > 512 {
		return errors.New("must be an absolute URL without fragment or credentials")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
		return errors.New("must use https (http only for localhost)")
	}
	return nil
}

func redirectWithError(w http.ResponseWriter, r *http.Request, redirectURI, state, code string) {
	u, _ := url.Parse(redirectURI)
	q := u.Query()
	q.Set("error", code)
	q.Set("state", state)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// finishSignIn runs after a successful second factor: it starts the ZeroID
// session (new random ID each time) and, if an application is waiting,
// issues it a single-use code and redirects back. Otherwise the user lands
// on their ZeroID account page.
func (s *Server) finishSignIn(w http.ResponseWriter, r *http.Request, rc *reqCtx, userID string) {
	ctx := r.Context()
	if old := cookieValue(r, ssoCookie); old != "" {
		_ = s.store.RevokeSession(ctx, secure.HashToken(old))
	}
	raw, hash, err := secure.NewToken()
	if err != nil {
		s.pageError(w, r, rc, "session token", err)
		return
	}
	sess, err := s.store.CreateScopedSession(ctx, userID, "", hash, SessionMaxAge, s.now(), rc.ip, rc.ua)
	if err != nil {
		s.pageError(w, r, rc, "create session", err)
		return
	}
	setCookie(w, ssoCookie, raw, SessionMaxAge)
	clearCookie(w, ticketCookie)
	s.redirectToClient(w, r, rc, userID, *sess.MFAAt)
}

// redirectToClient issues an authorization code for the pending request.
func (s *Server) redirectToClient(w http.ResponseWriter, r *http.Request, rc *reqCtx, userID string, mfaAt time.Time) {
	ctx := r.Context()
	ar := s.pendingAuthRequest(r)
	if ar == nil {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	raw, hash, err := secure.NewToken()
	if err == nil {
		err = s.store.CreateAuthCode(ctx, hash, ar.ClientID, userID, ar.RedirectURI, ar.CodeChallenge, mfaAt, AuthCodeTTL)
	}
	if err != nil {
		s.pageError(w, r, rc, "auth code", err)
		return
	}
	_ = s.store.DeleteAuthRequest(ctx, ar.ID)
	clearCookie(w, authReqCookie)
	if err := s.audit(ctx, rc, store.Event{UserID: userID, Type: store.EventOAuthAuthorize, Success: true,
		Detail: map[string]any{"stage": "code_issued", "client_id": ar.ClientID}}); err != nil {
		s.pageError(w, r, rc, "audit code", err)
		return
	}
	u, _ := url.Parse(ar.RedirectURI)
	q := u.Query()
	q.Set("code", raw)
	q.Set("state", ar.State)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// Sign-in steps
// ---------------------------------------------------------------------------

// recordFailure counts a failed credential toward the 5-strike lockout and
// logs it; on the 5th it logs a lockout and revokes every live session of
// the account (including sessions held by connected applications).
func (s *Server) recordFailure(ctx context.Context, rc *reqCtx, u store.User, ev store.EventType, reason string) (bool, error) {
	lockedUntil, err := s.store.RecordFailedLogin(ctx, u.ID, MaxFailedAttempts, LockoutDuration)
	if err != nil {
		return false, err
	}
	_ = s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: ev, Success: false,
		Detail: map[string]any{"reason": reason}})
	if lockedUntil == nil {
		return false, nil
	}
	n, _ := s.store.RevokeAllSessions(ctx, u.ID)
	_ = s.store.InvalidateTokens(ctx, u.ID, store.PurposeLoginTicket)
	_ = s.store.InvalidateTokens(ctx, u.ID, store.PurposeMFAEnroll)
	_ = s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventLockout, Success: true,
		Detail: map[string]any{"after": string(ev), "locked_until": lockedUntil.UTC().Format(time.RFC3339), "sessions_revoked": n}})
	return true, nil
}

func (s *Server) issueTicket(ctx context.Context, w http.ResponseWriter, userID string, purpose store.TokenPurpose, expiresAt time.Time) error {
	raw, hash, err := secure.NewToken()
	if err != nil {
		return err
	}
	if err := s.store.CreateTokenUntil(ctx, userID, purpose, hash, expiresAt); err != nil {
		return err
	}
	setCookie(w, ticketCookie, raw, time.Until(expiresAt)+time.Second)
	return nil
}

func (s *Server) ticketExpired(w http.ResponseWriter, r *http.Request) {
	clearCookie(w, ticketCookie)
	http.Redirect(w, r, "/login?m=expired", http.StatusSeeOther)
}

func (s *Server) lockedPage(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	clearCookie(w, ticketCookie)
	s.render(w, r, rc, http.StatusLocked, "login", pageData{"Title": "Sign in", "Error": notices["locked"]})
}

// GET /login
func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	d := pageData{"Title": "Sign in"}
	if n, ok := notices[r.URL.Query().Get("m")]; ok {
		if r.URL.Query().Get("m") == "expired" || r.URL.Query().Get("m") == "locked" {
			d["Error"] = n
		} else {
			d["Notice"] = n
		}
	}
	s.render(w, r, rc, http.StatusOK, "login", d)
}

// POST /login — step 1 (password). Success never creates a session: it
// issues a short single-use ticket for the TOTP step (or for enrollment).
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request, rc *reqCtx, f url.Values) {
	email, password := f.Get("email"), f.Get("password")
	fail := func(status int, text string) {
		s.render(w, r, rc, status, "login", pageData{"Title": "Sign in", "Error": text, "Email": email})
	}
	if validation.Email(email) != nil || password == "" || len(password) > 512 {
		fail(http.StatusBadRequest, "Enter a valid email and password.")
		return
	}
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleLoginIP, rc.ip, email); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	if err := s.limit(ctx, rc, r.URL.Path, ruleLoginAcct, email, email); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	u, err := s.store.GetUserByEmail(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		secure.BurnTime(ctx, password) // same cost as a real check (no user enumeration by timing)
		_ = s.audit(ctx, rc, store.Event{Email: email, Type: store.EventLoginPassword, Success: false,
			Detail: map[string]any{"reason": "unknown_account"}})
		fail(http.StatusUnauthorized, "Incorrect email or password.")
		return
	}
	if err != nil {
		s.pageError(w, r, rc, "login lookup", err)
		return
	}
	if u.IsLocked(s.now()) {
		_ = s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventLoginPassword, Success: false,
			Detail: map[string]any{"reason": "account_locked"}})
		s.lockedPage(w, r, rc)
		return
	}
	if err := secure.Verify(ctx, password, u.PasswordHash); err != nil {
		if !errors.Is(err, secure.ErrMismatch) {
			s.pageError(w, r, rc, "login verify", err)
			return
		}
		locked, err := s.recordFailure(ctx, rc, u, store.EventLoginPassword, "bad_password")
		if err != nil {
			s.pageError(w, r, rc, "login failure", err)
			return
		}
		if locked {
			s.lockedPage(w, r, rc)
			return
		}
		fail(http.StatusUnauthorized, "Incorrect email or password.")
		return
	}
	// The failure counter is NOT reset here, only after the second factor;
	// otherwise someone with the password could alternate password and TOTP
	// guesses forever without being locked out.
	if u.EmailVerifiedAt == nil {
		_ = s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventLoginPassword, Success: false,
			Detail: map[string]any{"reason": "email_unverified"}})
		s.render(w, r, rc, http.StatusForbidden, "verify", pageData{"Title": "Verify your email", "Email": email,
			"Error": "Verify your email address before signing in. Check your inbox or request a new link below."})
		return
	}
	cred, err := s.store.GetTOTP(ctx, u.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.pageError(w, r, rc, "login totp", err)
		return
	}
	enrolled := err == nil && cred.ConfirmedAt != nil
	_ = s.store.InvalidateTokens(ctx, u.ID, store.PurposeLoginTicket)
	_ = s.store.InvalidateTokens(ctx, u.ID, store.PurposeMFAEnroll)
	purpose, ttl, next := store.PurposeLoginTicket, LoginTicketTTL, "/totp"
	if !enrolled {
		purpose, ttl, next = store.PurposeMFAEnroll, EnrollTicketTTL, "/enroll"
	}
	if err := s.issueTicket(ctx, w, u.ID, purpose, s.now().Add(ttl)); err != nil {
		s.pageError(w, r, rc, "login ticket", err)
		return
	}
	_ = s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventLoginPassword, Success: true,
		Detail: map[string]any{"next": next}})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// GET /totp and GET /recovery
func (s *Server) handleTOTPPage(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	s.render(w, r, rc, http.StatusOK, "totp", pageData{"Title": "Authenticator code"})
}
func (s *Server) handleRecoveryPage(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	s.render(w, r, rc, http.StatusOK, "recovery", pageData{"Title": "Recovery code"})
}

// POST /totp and POST /recovery — step 2. Consumes the login ticket.
func (s *Server) handleTOTP(w http.ResponseWriter, r *http.Request, rc *reqCtx, f url.Values) {
	s.secondFactor(w, r, rc, f.Get("code"), false)
}
func (s *Server) handleRecovery(w http.ResponseWriter, r *http.Request, rc *reqCtx, f url.Values) {
	s.secondFactor(w, r, rc, f.Get("code"), true)
}

func (s *Server) secondFactor(w http.ResponseWriter, r *http.Request, rc *reqCtx, code string, recovery bool) {
	page, title, ev := "totp", "Authenticator code", store.EventLoginTOTP
	if recovery {
		page, title, ev = "recovery", "Recovery code", store.EventLoginRecoveryCode
	}
	fail := func(status int, text string) {
		s.render(w, r, rc, status, page, pageData{"Title": title, "Error": text})
	}
	if recovery && validation.RecoveryCode(code) != nil {
		fail(http.StatusBadRequest, "Enter one of your recovery codes, e.g. abcde-12345.")
		return
	}
	if !recovery && validation.TOTP(code) != nil {
		fail(http.StatusBadRequest, "Enter the 6-digit code shown in your authenticator.")
		return
	}
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleMFAIP, rc.ip, ""); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	raw := cookieValue(r, ticketCookie)
	if validation.Token(raw) != nil {
		s.ticketExpired(w, r)
		return
	}
	userID, ticketExp, err := s.store.ConsumeTokenWithExpiry(ctx, store.PurposeLoginTicket, secure.HashToken(raw))
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.pageError(w, r, rc, "consume ticket", err)
			return
		}
		_ = s.audit(ctx, rc, store.Event{Type: ev, Success: false, Detail: map[string]any{"reason": "no_valid_ticket"}})
		s.ticketExpired(w, r)
		return
	}
	if err := s.limit(ctx, rc, r.URL.Path, ruleMFAUser, userID, ""); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	u, err := s.store.GetUserByID(ctx, userID)
	if err != nil {
		s.pageError(w, r, rc, "second factor user", err)
		return
	}
	if u.IsLocked(s.now()) {
		s.lockedPage(w, r, rc)
		return
	}
	var ok bool
	reason := "wrong_recovery_code"
	remaining := 0
	if recovery {
		ok, remaining, err = s.checkRecoveryCode(ctx, u.ID, code)
	} else {
		var secret []byte
		if secret, _, err = s.totpSecret(ctx, u.ID); err == nil {
			ok, reason, err = s.checkTOTP(ctx, u.ID, secret, code)
		}
	}
	if err != nil {
		s.pageError(w, r, rc, "second factor check", err)
		return
	}
	if !ok {
		locked, err := s.recordFailure(ctx, rc, u, ev, reason)
		if err != nil {
			s.pageError(w, r, rc, "second factor failure", err)
			return
		}
		if locked {
			s.lockedPage(w, r, rc)
			return
		}
		// Retry inside the ORIGINAL 60-second window: a fresh single-use
		// ticket with the same deadline.
		if time.Until(ticketExp) < time.Second || s.issueTicket(ctx, w, u.ID, store.PurposeLoginTicket, ticketExp) != nil {
			s.ticketExpired(w, r)
			return
		}
		text := "That code is not valid. Check your authenticator and try again."
		switch {
		case reason == "replayed_code":
			text = "That code was already used. Wait for the next code and try again."
		case recovery:
			text = "That recovery code is not valid or was already used."
		}
		fail(http.StatusUnauthorized, text)
		return
	}
	detail := map[string]any{}
	if recovery {
		detail["recovery_codes_remaining"] = remaining
	}
	if err := s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: ev, Success: true, Detail: detail}); err != nil {
		s.pageError(w, r, rc, "audit second factor", err) // not logged -> not granted
		return
	}
	if err := s.store.ResetFailedLogins(ctx, u.ID); err != nil {
		s.pageError(w, r, rc, "reset failures", err)
		return
	}
	s.finishSignIn(w, r, rc, u.ID)
}

// totpSecret decrypts a user's TOTP secret (user ID = AEAD additional data).
func (s *Server) totpSecret(ctx context.Context, userID string) ([]byte, store.TOTPCredential, error) {
	cred, err := s.store.GetTOTP(ctx, userID)
	if err != nil {
		return nil, cred, err
	}
	secret, err := s.keys.Open(cred.SecretCiphertext, cred.SecretNonce, []byte(userID), cred.KeyVersion)
	return secret, cred, err
}

// checkTOTP validates a code and burns its time step (replay protection).
func (s *Server) checkTOTP(ctx context.Context, userID string, secret []byte, code string) (bool, string, error) {
	step, valid := secure.VerifyTOTP(secret, code, s.now())
	if !valid {
		return false, "wrong_code", nil
	}
	fresh, err := s.store.UseTOTPStep(ctx, userID, step)
	if err != nil {
		return false, "", err
	}
	if !fresh {
		return false, "replayed_code", nil
	}
	return true, "", nil
}

// checkRecoveryCode compares against every unused hash (constant work) and
// burns the match.
func (s *Server) checkRecoveryCode(ctx context.Context, userID, code string) (bool, int, error) {
	codes, err := s.store.ListUnusedRecoveryCodes(ctx, userID)
	if err != nil {
		return false, 0, err
	}
	norm := secure.NormalizeRecoveryCode(code)
	matchID := ""
	for _, c := range codes {
		if err := secure.Verify(ctx, norm, c.CodeHash); err == nil && matchID == "" {
			matchID = c.ID
		} else if err != nil && !errors.Is(err, secure.ErrMismatch) {
			return false, 0, err
		}
	}
	if matchID == "" {
		return false, len(codes), nil
	}
	used, err := s.store.UseRecoveryCode(ctx, matchID)
	if err != nil || !used {
		return false, len(codes), err
	}
	return true, len(codes) - 1, nil
}

// ---------------------------------------------------------------------------
// First-time authenticator enrollment (hard 2FA: no way around it)
// ---------------------------------------------------------------------------

// GET /enroll — shows a NEW secret as a QR code. The enrollment ticket is
// only peeked here; POST /enroll consumes it.
func (s *Server) handleEnrollPage(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	s.renderEnroll(w, r, rc, http.StatusOK, "")
}

func (s *Server) renderEnroll(w http.ResponseWriter, r *http.Request, rc *reqCtx, status int, errText string) {
	raw := cookieValue(r, ticketCookie)
	if validation.Token(raw) != nil {
		s.ticketExpired(w, r)
		return
	}
	userID, err := s.store.PeekToken(r.Context(), store.PurposeMFAEnroll, secure.HashToken(raw))
	if err != nil {
		s.ticketExpired(w, r)
		return
	}
	s.renderEnrollFor(w, r, rc, userID, status, errText)
}

// renderEnrollFor shows the user's pending (unconfirmed) secret, creating
// one if there is none yet, so a mistyped code does not force a re-scan.
func (s *Server) renderEnrollFor(w http.ResponseWriter, r *http.Request, rc *reqCtx, userID string, status int, errText string) {
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleEnrollUser, userID, ""); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	u, err := s.store.GetUserByID(ctx, userID)
	if err != nil {
		s.pageError(w, r, rc, "enroll user", err)
		return
	}
	secret, cred, err := s.totpSecret(ctx, u.ID)
	switch {
	case err == nil && cred.ConfirmedAt != nil:
		s.renderMessage(w, r, rc, http.StatusConflict, "Already enrolled", "", "An authenticator is already enrolled for this account.")
		return
	case err == nil:
		// reuse the pending secret
	case errors.Is(err, store.ErrNotFound):
		if secret, err = secure.NewTOTPSecret(); err != nil {
			s.pageError(w, r, rc, "totp secret", err)
			return
		}
		ct, nonce, ver, err := s.keys.Seal(secret, []byte(u.ID))
		if err == nil {
			err = s.store.SaveTOTP(ctx, u.ID, ct, nonce, ver)
		}
		if err != nil {
			s.pageError(w, r, rc, "save totp", err)
			return
		}
		_ = s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventTOTPEnroll, Success: true,
			Detail: map[string]any{"stage": "secret_issued"}})
	default:
		s.pageError(w, r, rc, "load totp", err)
		return
	}
	code, err := qr.Encode(secure.TOTPURI(s.cfg.Issuer, u.Email, secret), qr.M)
	if err != nil {
		s.pageError(w, r, rc, "qr", err)
		return
	}
	code.Scale = 6
	key := secure.EncodeTOTPSecret(secret)
	var grouped []byte
	for i := 0; i < len(key); i++ {
		if i > 0 && i%4 == 0 {
			grouped = append(grouped, ' ')
		}
		grouped = append(grouped, key[i])
	}
	s.render(w, r, rc, status, "enroll", pageData{
		"Title":   "Set up your authenticator",
		"Account": u.Email,
		"Secret":  string(grouped),
		// Generated by us from a PNG encoder: safe to mark as a URL.
		"QR":    template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())), // nosemgrep: go.lang.security.audit.xss.template-html-does-not-escape.unsafe-template-type, go.lang.security.audit.net.unescaped-data-in-url.unescaped-data-in-url -- data URI from our own PNG encoder, no user input
		"Error": errText,
	})
}

// POST /enroll — the first valid code confirms the authenticator; recovery
// codes are generated and shown exactly once; the user is signed in.
func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request, rc *reqCtx, f url.Values) {
	code := f.Get("code")
	if validation.TOTP(code) != nil {
		s.renderEnroll(w, r, rc, http.StatusBadRequest, "Enter the 6-digit code shown in your authenticator.")
		return
	}
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleMFAIP, rc.ip, ""); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	raw := cookieValue(r, ticketCookie)
	if validation.Token(raw) != nil {
		s.ticketExpired(w, r)
		return
	}
	userID, ticketExp, err := s.store.ConsumeTokenWithExpiry(ctx, store.PurposeMFAEnroll, secure.HashToken(raw))
	if err != nil {
		s.ticketExpired(w, r)
		return
	}
	if err := s.limit(ctx, rc, r.URL.Path, ruleMFAUser, userID, ""); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	u, err := s.store.GetUserByID(ctx, userID)
	if err != nil {
		s.pageError(w, r, rc, "enroll user", err)
		return
	}
	if u.IsLocked(s.now()) {
		s.lockedPage(w, r, rc)
		return
	}
	secret, cred, err := s.totpSecret(ctx, u.ID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && cred.ConfirmedAt != nil) {
		s.renderMessage(w, r, rc, http.StatusConflict, "Start again", "", "Please sign in again to restart enrollment.")
		return
	}
	if err != nil {
		s.pageError(w, r, rc, "enroll secret", err)
		return
	}
	ok, reason, err := s.checkTOTP(ctx, u.ID, secret, code)
	if err != nil {
		s.pageError(w, r, rc, "enroll check", err)
		return
	}
	if !ok {
		locked, err := s.recordFailure(ctx, rc, u, store.EventTOTPEnroll, reason)
		if err != nil {
			s.pageError(w, r, rc, "enroll failure", err)
			return
		}
		if locked {
			s.lockedPage(w, r, rc)
			return
		}
		if s.issueTicket(ctx, w, u.ID, store.PurposeMFAEnroll, ticketExp) != nil {
			s.ticketExpired(w, r)
			return
		}
		s.renderEnrollFor(w, r, rc, u.ID, http.StatusUnauthorized, "That code was not accepted. Check that your device clock is correct and try the next code.")
		return
	}
	codes, hashes, err := secure.NewRecoveryCodes(ctx)
	if err == nil {
		err = s.store.ReplaceRecoveryCodes(ctx, u.ID, hashes)
	}
	if err != nil {
		s.pageError(w, r, rc, "recovery codes", err)
		return
	}
	if err := s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventTOTPEnroll, Success: true,
		Detail: map[string]any{"stage": "confirmed", "recovery_codes": len(codes)}}); err != nil {
		s.pageError(w, r, rc, "audit enroll", err)
		return
	}
	if err := s.store.ResetFailedLogins(ctx, u.ID); err != nil {
		s.pageError(w, r, rc, "reset failures", err)
		return
	}
	// Start the ZeroID session now, but show the codes BEFORE returning to
	// the application; "Continue" (POST /continue) does the redirect.
	if old := cookieValue(r, ssoCookie); old != "" {
		_ = s.store.RevokeSession(ctx, secure.HashToken(old))
	}
	rawSess, hash, err := secure.NewToken()
	if err == nil {
		_, err = s.store.CreateScopedSession(ctx, u.ID, "", hash, SessionMaxAge, s.now(), rc.ip, rc.ua)
	}
	if err != nil {
		s.pageError(w, r, rc, "create session", err)
		return
	}
	setCookie(w, ssoCookie, rawSess, SessionMaxAge)
	clearCookie(w, ticketCookie)
	s.render(w, r, rc, http.StatusOK, "codes", pageData{"Title": "Save your recovery codes", "Codes": codes, "Continue": true})
}

// POST /continue — after viewing recovery codes: back to the application.
func (s *Server) handleContinue(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	mfaAt := s.now()
	if rc.sess.MFAAt != nil {
		mfaAt = *rc.sess.MFAAt
	}
	s.redirectToClient(w, r, rc, rc.sess.UserID, mfaAt)
}
