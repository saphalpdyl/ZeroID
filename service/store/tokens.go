package store

import (
	"context"
	"time"
)

// TokenPurpose matches the CHECK constraint on one_time_tokens.purpose.
type TokenPurpose string

const (
	PurposeEmailVerify   TokenPurpose = "email_verify"   // proposal: 15 min
	PurposePasswordReset TokenPurpose = "password_reset" // proposal: 15 min
	PurposeLoginTicket   TokenPurpose = "login_ticket"   // proposal: 60 s
)

// CreateToken stores the SHA-256 hash of a freshly generated random token.
// The raw token goes only in the email or cookie, never in the database.
func (s *Store) CreateToken(ctx context.Context, userID string, purpose TokenPurpose, tokenHash []byte, ttl time.Duration) error {
	_, err := s.db.Exec(ctx,
		`INSERT INTO one_time_tokens (user_id, purpose, token_hash, expires_at)
		 VALUES ($1, $2, $3, now() + make_interval(secs => $4))`,
		userID, string(purpose), tokenHash, ttl.Seconds())
	if err != nil {
		return notFound("create token", err)
	}
	return nil
}

// ConsumeToken checks and burns a token in ONE statement: it must exist, have
// the right purpose, be unexpired and unused. Returns the owner's user id, or
// ErrNotFound for any invalid token (the caller should not reveal which rule
// failed). A token can never be consumed twice, even by parallel requests.
func (s *Store) ConsumeToken(ctx context.Context, purpose TokenPurpose, tokenHash []byte) (string, error) {
	var userID string
	err := s.db.QueryRow(ctx,
		`UPDATE one_time_tokens SET used_at = now()
		 WHERE token_hash = $1 AND purpose = $2 AND used_at IS NULL AND expires_at > now()
		 RETURNING user_id`,
		tokenHash, string(purpose)).Scan(&userID)
	if err != nil {
		return "", notFound("consume token", err)
	}
	return userID, nil
}

// DeleteExpiredTokens removes old tokens (optional housekeeping).
func (s *Store) DeleteExpiredTokens(ctx context.Context) (int64, error) {
	tag, err := s.db.Exec(ctx,
		`DELETE FROM one_time_tokens WHERE expires_at < now() - interval '1 day'`)
	if err != nil {
		return 0, notFound("delete expired tokens", err)
	}
	return tag.RowsAffected(), nil
}

// PurposeMFAEnroll is the 10-minute ticket that lets a user who passed the
// password step enroll an authenticator (added in migration 003).
const PurposeMFAEnroll TokenPurpose = "mfa_enroll"

// CreateTokenUntil stores a token with an absolute expiry. Used to re-issue a
// login ticket after a wrong TOTP code WITHOUT extending its lifetime.
func (s *Store) CreateTokenUntil(ctx context.Context, userID string, purpose TokenPurpose, tokenHash []byte, expiresAt time.Time) error {
	_, err := s.db.Exec(ctx,
		`INSERT INTO one_time_tokens (user_id, purpose, token_hash, expires_at) VALUES ($1, $2, $3, $4)`,
		userID, string(purpose), tokenHash, expiresAt)
	if err != nil {
		return notFound("create token", err)
	}
	return nil
}

// ConsumeTokenWithExpiry is ConsumeToken that also returns the token's
// expiry, so a replacement ticket can keep the original deadline.
func (s *Store) ConsumeTokenWithExpiry(ctx context.Context, purpose TokenPurpose, tokenHash []byte) (string, time.Time, error) {
	var userID string
	var expiresAt time.Time
	err := s.db.QueryRow(ctx,
		`UPDATE one_time_tokens SET used_at = now()
		 WHERE token_hash = $1 AND purpose = $2 AND used_at IS NULL AND expires_at > now()
		 RETURNING user_id, expires_at`,
		tokenHash, string(purpose)).Scan(&userID, &expiresAt)
	if err != nil {
		return "", time.Time{}, notFound("consume token", err)
	}
	return userID, expiresAt, nil
}

// PeekToken returns the owner of a valid (unused, unexpired) token without
// burning it. Use only where a later ConsumeToken does the real, atomic check.
func (s *Store) PeekToken(ctx context.Context, purpose TokenPurpose, tokenHash []byte) (string, error) {
	var userID string
	err := s.db.QueryRow(ctx,
		`SELECT user_id FROM one_time_tokens
		 WHERE token_hash = $1 AND purpose = $2 AND used_at IS NULL AND expires_at > now()`,
		tokenHash, string(purpose)).Scan(&userID)
	if err != nil {
		return "", notFound("peek token", err)
	}
	return userID, nil
}

// InvalidateTokens burns every outstanding token of one purpose for a user,
// e.g. old verification links when a new one is sent, or old login tickets
// when the user logs in again.
func (s *Store) InvalidateTokens(ctx context.Context, userID string, purpose TokenPurpose) error {
	_, err := s.db.Exec(ctx,
		`UPDATE one_time_tokens SET used_at = now()
		 WHERE user_id = $1 AND purpose = $2 AND used_at IS NULL`, userID, string(purpose))
	if err != nil {
		return notFound("invalidate tokens", err)
	}
	return nil
}
