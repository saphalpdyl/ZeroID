package server

// Route tables: everything not listed here does not exist (deny by default).
// Read them as access-control matrices.

// publicRoutes are ZeroID's own pages (browser-facing listener). Every POST
// gets Origin + CSRF checks and accepts only the listed form fields.
func (s *Server) publicRoutes() []publicRoute {
	return []publicRoute{
		{pattern: "GET /{$}", h: s.handleHome},

		// An application sends the user here to sign in.
		{pattern: "GET /authorize", h: s.handleAuthorize},
		{pattern: "GET /authorize/cancel", h: s.handleAuthorizeCancel},

		// Sign-in steps.
		{pattern: "GET /login", h: s.handleLoginPage},
		{pattern: "POST /login", fields: []string{"email", "password"}, h: s.handleLogin},
		{pattern: "GET /totp", h: s.handleTOTPPage},
		{pattern: "POST /totp", fields: []string{"code"}, h: s.handleTOTP},
		{pattern: "GET /recovery", h: s.handleRecoveryPage},
		{pattern: "POST /recovery", fields: []string{"code"}, h: s.handleRecovery},
		{pattern: "GET /enroll", h: s.handleEnrollPage},
		{pattern: "POST /enroll", fields: []string{"code"}, h: s.handleEnroll},
		{pattern: "POST /continue", session: true, h: s.handleContinue},

		// Account creation and recovery.
		{pattern: "GET /register", h: s.handleRegisterPage},
		{pattern: "POST /register", fields: []string{"email", "password", "confirm"}, h: s.handleRegister},
		{pattern: "GET /verify-email", h: s.handleVerifyPage},
		{pattern: "POST /verify-email", fields: []string{"token"}, h: s.handleVerify},
		{pattern: "POST /verify-email/resend", fields: []string{"email"}, h: s.handleResend},
		{pattern: "GET /forgot-password", h: s.handleForgotPage},
		{pattern: "POST /forgot-password", fields: []string{"email"}, h: s.handleForgot},
		{pattern: "GET /reset-password", h: s.handleResetPage},
		{pattern: "POST /reset-password", fields: []string{"token", "password", "confirm", "code"}, h: s.handleReset},

		// Signed in to ZeroID.
		{pattern: "GET /account", session: true, h: s.handleAccount},
		{pattern: "POST /account/stepup", fields: []string{"code"}, session: true, h: s.handleStepUp},
		{pattern: "POST /account/recovery-codes", session: true, freshMFA: true, h: s.handleRegenerate},
		{pattern: "POST /account/revoke-all", session: true, freshMFA: true, h: s.handleRevokeAll},
		{pattern: "POST /logout", h: s.handleLogout},
	}
}

// internalRoutes are server-to-server (mTLS listener).
func (s *Server) internalRoutes() []internalRoute {
	portal := []string{RolePortal}
	admin := []string{RoleAdmin}
	return []internalRoute{
		{pattern: "GET /healthz", roles: []string{RolePortal, RoleAdmin}, h: s.handleHealth},

		// Customer apps (OAuth clients).
		{pattern: "POST /oauth/token", roles: portal, h: s.handleToken},
		{pattern: "GET /oauth/session", roles: portal, h: s.handleSession},
		{pattern: "POST /oauth/session/revoke", roles: portal, h: s.handleSessionRevoke},

		// Operators.
		{pattern: "GET /admin/events", roles: admin, h: s.handleAdminEvents},
		{pattern: "POST /admin/users/unlock", roles: admin, h: s.handleAdminUnlock},
		{pattern: "POST /admin/users/revoke-sessions", roles: admin, h: s.handleAdminRevokeSessions},
	}
}
