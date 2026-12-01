package store

import (
	"context"
	"time"
)

// AuthRequest is a pending /authorize request (migration 004).
type AuthRequest struct {
	ID            string
	ClientID      string
	RedirectURI   string
	State         string
	CodeChallenge string
	ExpiresAt     time.Time
}

// CreateAuthRequest stores a validated authorization request; the browser
// only gets the random ID whose hash is requestHash.
func (s *Store) CreateAuthRequest(ctx context.Context, requestHash []byte, clientID, redirectURI, state, codeChallenge string, ttl time.Duration) error {
	_, err := s.db.Exec(ctx,
		`INSERT INTO authorization_requests (request_hash, client_id, redirect_uri, state, code_challenge, expires_at)
		 VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))`,
		requestHash, clientID, redirectURI, state, codeChallenge, ttl.Seconds())
	if err != nil {
		return notFound("create auth request", err)
	}
	return nil
}

// GetAuthRequest returns an unexpired authorization request.
func (s *Store) GetAuthRequest(ctx context.Context, requestHash []byte) (AuthRequest, error) {
	var a AuthRequest
	err := s.db.QueryRow(ctx,
		`SELECT id, client_id, redirect_uri, state, code_challenge, expires_at
		 FROM authorization_requests WHERE request_hash = $1 AND expires_at > now()`, requestHash).
		Scan(&a.ID, &a.ClientID, &a.RedirectURI, &a.State, &a.CodeChallenge, &a.ExpiresAt)
	if err != nil {
		return AuthRequest{}, notFound("get auth request", err)
	}
	return a, nil
}

// DeleteAuthRequest removes a request once it has been answered.
func (s *Store) DeleteAuthRequest(ctx context.Context, id string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM authorization_requests WHERE id = $1`, id)
	if err != nil {
		return notFound("delete auth request", err)
	}
	return nil
}

// CreateAuthCode stores a new authorization code (hash only).
func (s *Store) CreateAuthCode(ctx context.Context, codeHash []byte, clientID, userID, redirectURI, codeChallenge string, mfaAt time.Time, ttl time.Duration) error {
	_, err := s.db.Exec(ctx,
		`INSERT INTO authorization_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, mfa_at, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7))`,
		codeHash, clientID, userID, redirectURI, codeChallenge, mfaAt, ttl.Seconds())
	if err != nil {
		return notFound("create auth code", err)
	}
	return nil
}

// AuthCode is a consumed authorization code.
type AuthCode struct {
	ID            string
	UserID        string
	RedirectURI   string
	CodeChallenge string
	MFAAt         time.Time
}

// ConsumeAuthCode burns a code in ONE statement: it must exist, belong to the
// calling client, be unused and unexpired.
func (s *Store) ConsumeAuthCode(ctx context.Context, codeHash []byte, clientID string) (AuthCode, error) {
	var c AuthCode
	err := s.db.QueryRow(ctx,
		`UPDATE authorization_codes SET used_at = now()
		 WHERE code_hash = $1 AND client_id = $2 AND used_at IS NULL AND expires_at > now()
		 RETURNING id, user_id, redirect_uri, code_challenge, mfa_at`, codeHash, clientID).
		Scan(&c.ID, &c.UserID, &c.RedirectURI, &c.CodeChallenge, &c.MFAAt)
	if err != nil {
		return AuthCode{}, notFound("consume auth code", err)
	}
	return c, nil
}

// AttachCodeSession records which session a code produced.
func (s *Store) AttachCodeSession(ctx context.Context, codeID, sessionID string) error {
	_, err := s.db.Exec(ctx, `UPDATE authorization_codes SET session_id = $2 WHERE id = $1`, codeID, sessionID)
	if err != nil {
		return notFound("attach code session", err)
	}
	return nil
}

// RevokeReplayedCode handles a second use of an already-used code (RFC 6749
// §4.1.2): the session issued from it is revoked. Returns the affected user
// ID ("" if the code is unknown or was never used).
func (s *Store) RevokeReplayedCode(ctx context.Context, codeHash []byte) (string, error) {
	var userID string
	err := s.db.QueryRow(ctx,
		`WITH c AS (SELECT user_id, session_id FROM authorization_codes WHERE code_hash = $1 AND used_at IS NOT NULL),
		      r AS (UPDATE sessions SET revoked_at = now()
		            WHERE id = (SELECT session_id FROM c) AND revoked_at IS NULL)
		 SELECT user_id::text FROM c`, codeHash).Scan(&userID)
	if err != nil {
		return "", notFound("revoke replayed code", err)
	}
	return userID, nil
}

// CreateScopedSession starts a session. clientID "" = a session on ZeroID
// itself; otherwise the session belongs to that client party.
func (s *Store) CreateScopedSession(ctx context.Context, userID, clientID string, sessionHash []byte, maxAge time.Duration, mfaAt time.Time, ip, userAgent string) (Session, error) {
	var sess Session
	err := s.db.QueryRow(ctx,
		`INSERT INTO sessions (session_hash, user_id, client_id, expires_at, mfa_at, ip, user_agent)
		 VALUES ($1, $2, NULLIF($3, ''), now() + make_interval(secs => $4), $5, NULLIF($6, '')::inet, NULLIF(left($7, 512), ''))
		 RETURNING id, user_id, created_at, last_seen_at, expires_at, mfa_at`,
		sessionHash, userID, clientID, maxAge.Seconds(), mfaAt, ip, userAgent).
		Scan(&sess.ID, &sess.UserID, &sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt, &sess.MFAAt)
	if err != nil {
		return Session{}, notFound("create session", err)
	}
	return sess, nil
}

// ValidateScopedSession is ValidateSession restricted to one scope: a ZeroID
// session (clientID "") can't be used by a client, and a client's session
// can't be used on ZeroID or by another client.
func (s *Store) ValidateScopedSession(ctx context.Context, sessionHash []byte, clientID string, idleTimeout time.Duration) (Session, error) {
	var sess Session
	err := s.db.QueryRow(ctx,
		`UPDATE sessions SET last_seen_at = now()
		 WHERE session_hash = $1
		   AND client_id IS NOT DISTINCT FROM NULLIF($2, '')
		   AND revoked_at IS NULL
		   AND expires_at > now()
		   AND last_seen_at > now() - make_interval(secs => $3)
		 RETURNING id, user_id, created_at, last_seen_at, expires_at, mfa_at`,
		sessionHash, clientID, idleTimeout.Seconds()).
		Scan(&sess.ID, &sess.UserID, &sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt, &sess.MFAAt)
	if err != nil {
		return Session{}, notFound("validate session", err)
	}
	sess.MFAAt = ptrTime(sess.MFAAt)
	return sess, nil
}

// RevokeScopedSession revokes a session only if it belongs to clientID.
// Returns the owner's user ID, or ErrNotFound.
func (s *Store) RevokeScopedSession(ctx context.Context, sessionHash []byte, clientID string) (string, error) {
	var userID string
	err := s.db.QueryRow(ctx,
		`UPDATE sessions SET revoked_at = now()
		 WHERE session_hash = $1 AND client_id IS NOT DISTINCT FROM NULLIF($2, '') AND revoked_at IS NULL
		 RETURNING user_id`, sessionHash, clientID).Scan(&userID)
	if err != nil {
		return "", notFound("revoke session", err)
	}
	return userID, nil
}

// DeleteExpiredOAuth removes old authorization requests and codes (housekeeping).
func (s *Store) DeleteExpiredOAuth(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM authorization_requests WHERE expires_at < now() - interval '1 hour'`)
	if err == nil {
		_, err = s.db.Exec(ctx, `DELETE FROM authorization_codes WHERE expires_at < now() - interval '1 day'`)
	}
	if err != nil {
		return notFound("delete expired oauth", err)
	}
	return nil
}
