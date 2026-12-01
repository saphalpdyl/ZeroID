package server

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"zeroid/secure"
	"zeroid/store"
	"zeroid/validation"
)

// sendMail runs in the background so response time does not reveal whether
// an email was sent (account enumeration). Failures are logged.
func (s *Server) sendMail(kind string, f func() error) {
	go func() {
		if err := f(); err != nil {
			s.log.Error("email send failed", "kind", kind, "err", err)
		}
	}()
}

// ---------------------------------------------------------------------------
// Registration and email verification
// ---------------------------------------------------------------------------

func (s *Server) handleRegisterPage(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	s.render(w, r, rc, http.StatusOK, "register", pageData{"Title": "Create your ZeroID"})
}

// POST /register — identical answer whether or not the email is taken.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request, rc *reqCtx, f url.Values) {
	email, password := f.Get("email"), f.Get("password")
	fail := func(text string) {
		s.render(w, r, rc, http.StatusBadRequest, "register", pageData{"Title": "Create your ZeroID", "Error": text, "Email": email})
	}
	switch {
	case validation.Email(email) != nil:
		fail("Enter a valid email address.")
		return
	case validation.Password(password) != nil:
		fail("Use a password of 12 to 128 characters.")
		return
	case password != f.Get("confirm"):
		fail("Passwords do not match.")
		return
	case strings.EqualFold(password, email):
		fail("Your password must not be your email address.")
		return
	}
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleRegisterIP, rc.ip, email); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	hash, err := secure.HashPassword(ctx, password)
	if err != nil {
		s.pageError(w, r, rc, "register hash", err)
		return
	}
	done := func() {
		s.renderMessage(w, r, rc, http.StatusAccepted, "Check your inbox",
			"We sent a verification link to that address. It expires in 15 minutes and works once.", "")
	}
	u, err := s.store.CreateUser(ctx, email, hash)
	if errors.Is(err, store.ErrEmailTaken) {
		_ = s.audit(ctx, rc, store.Event{Email: email, Type: store.EventRegister, Success: false,
			Detail: map[string]any{"reason": "email_taken"}})
		if s.allowQuiet(ctx, ruleEmailAcct, email) {
			s.sendMail("account_exists", func() error { return s.mail.SendAccountExists(email, s.cfg.PublicURL) })
		}
		done()
		return
	}
	if err != nil {
		s.pageError(w, r, rc, "register create", err)
		return
	}
	raw, tokHash, err := secure.NewToken()
	if err == nil {
		err = s.store.CreateToken(ctx, u.ID, store.PurposeEmailVerify, tokHash, EmailTokenTTL)
	}
	if err != nil {
		s.pageError(w, r, rc, "register token", err)
		return
	}
	_ = s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventRegister, Success: true})
	s.sendMail("verification", func() error { return s.mail.SendVerification(u.Email, raw, s.cfg.PublicURL) })
	done()
}

// GET /verify-email?token=… — shows a confirm button; the token is only
// consumed by the POST, so link scanners that prefetch URLs can't burn it.
func (s *Server) handleVerifyPage(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	d := pageData{"Title": "Verify your email"}
	if t := r.URL.Query().Get("token"); validation.Token(t) == nil {
		d["Token"] = t
	}
	s.render(w, r, rc, http.StatusOK, "verify", d)
}

// POST /verify-email
func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request, rc *reqCtx, f url.Values) {
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleTokenIP, rc.ip, ""); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	bad := func() {
		s.render(w, r, rc, http.StatusBadRequest, "verify", pageData{"Title": "Verify your email",
			"Error": "This verification link is invalid or has expired. Request a new one below."})
	}
	token := f.Get("token")
	if validation.Token(token) != nil {
		bad()
		return
	}
	userID, err := s.store.ConsumeToken(ctx, store.PurposeEmailVerify, secure.HashToken(token))
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.pageError(w, r, rc, "email verify", err)
			return
		}
		_ = s.audit(ctx, rc, store.Event{Type: store.EventEmailVerify, Success: false, Detail: map[string]any{"reason": "invalid_or_expired_token"}})
		bad()
		return
	}
	if err := s.store.MarkEmailVerified(ctx, userID); err != nil {
		s.pageError(w, r, rc, "mark verified", err)
		return
	}
	_ = s.audit(ctx, rc, store.Event{UserID: userID, Type: store.EventEmailVerify, Success: true})
	http.Redirect(w, r, "/login?m=verified", http.StatusSeeOther)
}

// POST /verify-email/resend — generic answer.
func (s *Server) handleResend(w http.ResponseWriter, r *http.Request, rc *reqCtx, f url.Values) {
	email := f.Get("email")
	if validation.Email(email) != nil {
		s.render(w, r, rc, http.StatusBadRequest, "verify", pageData{"Title": "Verify your email", "Error": "Enter a valid email address."})
		return
	}
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleEmailIP, rc.ip, email); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	defer s.renderMessage(w, r, rc, http.StatusAccepted, "Check your inbox", "If that account exists and is unverified, a new link is on its way.", "")
	u, err := s.store.GetUserByEmail(ctx, email)
	if err != nil || u.EmailVerifiedAt != nil || !s.allowQuiet(ctx, ruleEmailAcct, email) {
		return
	}
	raw, hash, err := secure.NewToken()
	if err == nil {
		_ = s.store.InvalidateTokens(ctx, u.ID, store.PurposeEmailVerify) // old links stop working
		err = s.store.CreateToken(ctx, u.ID, store.PurposeEmailVerify, hash, EmailTokenTTL)
	}
	if err != nil {
		s.log.Error("resend token", "err", err)
		return
	}
	_ = s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventRegister, Success: true,
		Detail: map[string]any{"action": "verification_resent"}})
	s.sendMail("verification", func() error { return s.mail.SendVerification(u.Email, raw, s.cfg.PublicURL) })
}

// ---------------------------------------------------------------------------
// Password reset (needs the emailed token AND a second factor)
// ---------------------------------------------------------------------------

func (s *Server) handleForgotPage(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	s.render(w, r, rc, http.StatusOK, "forgot", pageData{"Title": "Forgot password"})
}

func (s *Server) handleForgot(w http.ResponseWriter, r *http.Request, rc *reqCtx, f url.Values) {
	email := f.Get("email")
	if validation.Email(email) != nil {
		s.render(w, r, rc, http.StatusBadRequest, "forgot", pageData{"Title": "Forgot password", "Error": "Enter a valid email address."})
		return
	}
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleEmailIP, rc.ip, email); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	defer s.renderMessage(w, r, rc, http.StatusAccepted, "Check your inbox",
		"If an account exists for that address, a reset link is on its way. It expires in 15 minutes.", "")
	u, err := s.store.GetUserByEmail(ctx, email)
	if err != nil || u.EmailVerifiedAt == nil {
		reason := "unknown_account"
		if err == nil {
			reason = "email_unverified"
		}
		_ = s.audit(ctx, rc, store.Event{Email: email, Type: store.EventPasswordResetRequest, Success: false, Detail: map[string]any{"reason": reason}})
		return
	}
	if !s.allowQuiet(ctx, ruleEmailAcct, email) {
		_ = s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventPasswordResetRequest, Success: false, Detail: map[string]any{"reason": "per_account_limit"}})
		return
	}
	raw, hash, err := secure.NewToken()
	if err == nil {
		_ = s.store.InvalidateTokens(ctx, u.ID, store.PurposePasswordReset)
		err = s.store.CreateToken(ctx, u.ID, store.PurposePasswordReset, hash, ResetTokenTTL)
	}
	if err != nil {
		s.log.Error("reset token", "err", err)
		return
	}
	_ = s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventPasswordResetRequest, Success: true})
	s.sendMail("password_reset", func() error { return s.mail.SendPasswordReset(u.Email, raw, s.cfg.PublicURL) })
}

func (s *Server) handleResetPage(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	d := pageData{"Title": "Choose a new password"}
	if t := r.URL.Query().Get("token"); validation.Token(t) == nil {
		d["Token"] = t
	} else {
		d["Error"] = "No valid reset token found. Open the link from your email again."
	}
	s.render(w, r, rc, http.StatusOK, "reset", d)
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request, rc *reqCtx, f url.Values) {
	token, password, code := f.Get("token"), f.Get("password"), strings.TrimSpace(f.Get("code"))
	fail := func(status int, text string) {
		d := pageData{"Title": "Choose a new password", "Error": text}
		if validation.Token(token) == nil {
			d["Token"] = token
		}
		s.render(w, r, rc, status, "reset", d)
	}
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleTokenIP, rc.ip, ""); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	invalidLink := "This reset link is invalid or has expired. Request a new one."
	if validation.Token(token) != nil {
		fail(http.StatusBadRequest, invalidLink)
		return
	}
	if validation.Password(password) != nil {
		fail(http.StatusBadRequest, "Use a password of 12 to 128 characters.")
		return
	}
	if password != f.Get("confirm") {
		fail(http.StatusBadRequest, "Passwords do not match.")
		return
	}
	tokHash := secure.HashToken(token)
	userID, err := s.store.PeekToken(ctx, store.PurposePasswordReset, tokHash)
	if err != nil {
		_ = s.audit(ctx, rc, store.Event{Type: store.EventPasswordReset, Success: false, Detail: map[string]any{"reason": "invalid_or_expired_token"}})
		fail(http.StatusBadRequest, invalidLink)
		return
	}
	u, err := s.store.GetUserByID(ctx, userID)
	if err != nil {
		s.pageError(w, r, rc, "reset user", err)
		return
	}
	if strings.EqualFold(password, u.Email) {
		fail(http.StatusBadRequest, "Your password must not be your email address.")
		return
	}
	if u.IsLocked(s.now()) {
		fail(http.StatusLocked, notices["locked"])
		return
	}
	if err := s.limit(ctx, rc, r.URL.Path, ruleMFAUser, u.ID, ""); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	cred, err := s.store.GetTOTP(ctx, u.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.pageError(w, r, rc, "reset totp", err)
		return
	}
	if err == nil && cred.ConfirmedAt != nil {
		ok, reason := false, "wrong_code"
		switch {
		case validation.TOTP(code) == nil:
			var secret []byte
			if secret, _, err = s.totpSecret(ctx, u.ID); err == nil {
				ok, reason, err = s.checkTOTP(ctx, u.ID, secret, code)
			}
		case validation.RecoveryCode(code) == nil:
			reason = "wrong_recovery_code"
			ok, _, err = s.checkRecoveryCode(ctx, u.ID, code)
		}
		if err != nil {
			s.pageError(w, r, rc, "reset 2fa", err)
			return
		}
		if !ok {
			locked, err := s.recordFailure(ctx, rc, u, store.EventPasswordReset, reason)
			if err != nil {
				s.pageError(w, r, rc, "reset failure", err)
				return
			}
			if locked {
				fail(http.StatusLocked, notices["locked"])
				return
			}
			fail(http.StatusUnauthorized, "Enter a valid code from your authenticator (or one of your recovery codes).")
			return
		}
	}
	consumedBy, err := s.store.ConsumeToken(ctx, store.PurposePasswordReset, tokHash) // atomic; a parallel request may win
	if err != nil || consumedBy != u.ID {
		fail(http.StatusBadRequest, invalidLink)
		return
	}
	hash, err := secure.HashPassword(ctx, password)
	if err == nil {
		err = s.store.UpdatePasswordHash(ctx, u.ID, hash) // also clears lockout
	}
	if err != nil {
		s.pageError(w, r, rc, "reset update", err)
		return
	}
	n, _ := s.store.RevokeAllSessions(ctx, u.ID) // ZeroID and connected-app sessions
	_ = s.store.InvalidateTokens(ctx, u.ID, store.PurposeLoginTicket)
	_ = s.store.InvalidateTokens(ctx, u.ID, store.PurposeMFAEnroll)
	_ = s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventPasswordReset, Success: true,
		Detail: map[string]any{"sessions_revoked": n}})
	clearCookie(w, ssoCookie)
	http.Redirect(w, r, "/login?m=reset", http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// ZeroID account page (signed in to ZeroID itself)
// ---------------------------------------------------------------------------

type eventRow struct {
	Label, IP, When string
	Success         bool
}

var eventLabels = map[string]string{
	"register": "Account created", "email_verify": "Email verified", "login_password": "Password check",
	"login_totp": "Authenticator code", "login_recovery_code": "Recovery code used", "lockout": "Account locked",
	"logout": "Signed out", "session_revoked": "Sessions revoked", "totp_enroll": "Authenticator enrollment",
	"password_reset_request": "Password reset requested", "password_reset": "Password reset",
	"mfa_stepup": "Authenticator re-confirmed", "recovery_codes_regenerated": "Recovery codes regenerated",
	"csrf_rejected": "Blocked request (CSRF)", "rate_limited": "Rate limited", "admin_action": "Administrator action",
	"oauth_authorize": "App sign-in", "oauth_token": "App session started",
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	s.renderAccount(w, r, rc, http.StatusOK, pageData{})
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, rc *reqCtx, status int, d pageData) {
	ctx := r.Context()
	u, err := s.store.GetUserByID(ctx, rc.sess.UserID)
	if err != nil {
		s.pageError(w, r, rc, "account user", err)
		return
	}
	events, err := s.store.RecentEvents(ctx, u.ID, 10)
	if err != nil {
		s.pageError(w, r, rc, "account events", err)
		return
	}
	codes, err := s.store.ListUnusedRecoveryCodes(ctx, u.ID)
	if err != nil {
		s.pageError(w, r, rc, "account codes", err)
		return
	}
	rows := make([]eventRow, 0, len(events))
	for _, e := range events {
		label := eventLabels[string(e.Type)]
		if label == "" {
			label = string(e.Type)
		}
		rows = append(rows, eventRow{Label: label, IP: e.IP, When: e.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"), Success: e.Success})
	}
	fresh := rc.sess.MFAAt != nil && s.now().Sub(*rc.sess.MFAAt) <= FreshMFAWindow
	if code := r.URL.Query().Get("m"); d["Notice"] == nil && d["Error"] == nil {
		if code == "mfa" {
			d["Error"] = notices[code]
		} else if n, ok := notices[code]; ok && code == "stepup" {
			d["Notice"] = n
		}
	}
	d["Title"] = "Your ZeroID"
	d["Email"] = u.Email
	d["Verified"] = u.EmailVerifiedAt != nil
	d["Remaining"] = len(codes)
	d["LowCodes"] = len(codes) <= 2
	d["Fresh"] = fresh
	d["Events"] = rows
	d["Started"] = rc.sess.CreatedAt.UTC().Format("2006-01-02 15:04 UTC")
	d["Expires"] = rc.sess.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC")
	s.render(w, r, rc, status, "account", d)
}

// POST /account/stepup — re-confirm TOTP to unlock sensitive actions.
func (s *Server) handleStepUp(w http.ResponseWriter, r *http.Request, rc *reqCtx, f url.Values) {
	code := f.Get("code")
	if validation.TOTP(code) != nil {
		s.renderAccount(w, r, rc, http.StatusBadRequest, pageData{"Error": "Enter the 6-digit code shown in your authenticator."})
		return
	}
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleMFAUser, rc.sess.UserID, ""); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	u, err := s.store.GetUserByID(ctx, rc.sess.UserID)
	if err != nil {
		s.pageError(w, r, rc, "stepup user", err)
		return
	}
	secret, _, err := s.totpSecret(ctx, u.ID)
	if err != nil {
		s.pageError(w, r, rc, "stepup secret", err)
		return
	}
	ok, reason, err := s.checkTOTP(ctx, u.ID, secret, code)
	if err != nil {
		s.pageError(w, r, rc, "stepup check", err)
		return
	}
	if !ok {
		locked, err := s.recordFailure(ctx, rc, u, store.EventMFAStepUp, reason)
		if err != nil {
			s.pageError(w, r, rc, "stepup failure", err)
			return
		}
		if locked { // all sessions were revoked
			clearCookie(w, ssoCookie)
			s.lockedPage(w, r, rc)
			return
		}
		s.renderAccount(w, r, rc, http.StatusUnauthorized, pageData{"Error": "That code is not valid or was already used."})
		return
	}
	if err := s.audit(ctx, rc, store.Event{UserID: u.ID, Email: u.Email, Type: store.EventMFAStepUp, Success: true}); err != nil {
		s.pageError(w, r, rc, "audit stepup", err)
		return
	}
	_ = s.store.ResetFailedLogins(ctx, u.ID)
	if err := s.store.MarkSessionMFA(ctx, rc.sess.ID); err != nil {
		s.pageError(w, r, rc, "stepup mark", err)
		return
	}
	http.Redirect(w, r, "/account?m=stepup", http.StatusSeeOther)
}

// POST /account/recovery-codes (fresh MFA) — replaces all recovery codes.
func (s *Server) handleRegenerate(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	ctx := r.Context()
	if err := s.limit(ctx, rc, r.URL.Path, ruleSensitive, rc.sess.UserID, ""); err != nil {
		s.renderLimited(w, r, rc, err)
		return
	}
	codes, hashes, err := secure.NewRecoveryCodes(ctx)
	if err == nil {
		err = s.store.ReplaceRecoveryCodes(ctx, rc.sess.UserID, hashes)
	}
	if err != nil {
		s.pageError(w, r, rc, "regenerate codes", err)
		return
	}
	_ = s.audit(ctx, rc, store.Event{UserID: rc.sess.UserID, Type: store.EventRecoveryCodesRegenerated, Success: true,
		Detail: map[string]any{"count": len(codes)}})
	s.render(w, r, rc, http.StatusOK, "codes", pageData{"Title": "New recovery codes", "Codes": codes,
		"Notice": "Your old recovery codes no longer work."})
}

// POST /account/revoke-all (fresh MFA) — sign out everywhere, including
// every connected application's session.
func (s *Server) handleRevokeAll(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	ctx := r.Context()
	n, err := s.store.RevokeAllSessions(ctx, rc.sess.UserID)
	if err != nil {
		s.pageError(w, r, rc, "revoke all", err)
		return
	}
	_ = s.audit(ctx, rc, store.Event{UserID: rc.sess.UserID, Type: store.EventSessionRevoked, Success: true,
		Detail: map[string]any{"scope": "all", "count": n}})
	clearCookie(w, ssoCookie)
	http.Redirect(w, r, "/login?m=revoked", http.StatusSeeOther)
}

// POST /logout — ends the ZeroID session (server-side, not just the cookie).
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	if raw := cookieValue(r, ssoCookie); raw != "" {
		if userID, err := s.store.RevokeScopedSession(r.Context(), secure.HashToken(raw), ""); err == nil {
			_ = s.audit(r.Context(), rc, store.Event{UserID: userID, Type: store.EventLogout, Success: true,
				Detail: map[string]any{"scope": "zeroid"}})
		}
	}
	clearCookie(w, ssoCookie)
	clearCookie(w, ticketCookie)
	http.Redirect(w, r, "/login?m=signedout", http.StatusSeeOther)
}

// GET / — ZeroID's home: the account page if signed in, else sign-in.
func (s *Server) handleHome(w http.ResponseWriter, r *http.Request, rc *reqCtx, _ url.Values) {
	if _, ok := s.ssoSession(r); ok {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
