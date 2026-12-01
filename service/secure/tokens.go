package secure

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

// NewToken returns a 256-bit random token (URL-safe base64, 43 chars) and the
// SHA-256 hash that is the only form stored in the database. Used for email
// verification, password reset, login tickets and session IDs.
func NewToken() (raw string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, HashToken(raw), nil
}

// HashToken is SHA-256(raw). Tokens are high-entropy random values, so a fast
// hash is sufficient (no dictionary to attack).
func HashToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

// CSRF tokens use the "signed double-submit cookie" pattern (OWASP CSRF
// cheat sheet): token = random || HMAC(key, random). The same value is set
// as a cookie and must be echoed in the X-CSRF-Token header. An attacker
// site can neither read the cookie nor forge a valid MAC.

// NewCSRFToken returns a fresh signed CSRF token.
func NewCSRFToken(key []byte) (string, error) {
	nonce := make([]byte, 18)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(nonce) + "." + enc.EncodeToString(csrfMAC(key, nonce)), nil
}

// ValidCSRFToken checks the token's signature.
func ValidCSRFToken(key []byte, token string) bool {
	nonceB64, macB64, ok := strings.Cut(token, ".")
	if !ok || len(token) > 128 {
		return false
	}
	enc := base64.RawURLEncoding
	nonce, err1 := enc.DecodeString(nonceB64)
	mac, err2 := enc.DecodeString(macB64)
	if err1 != nil || err2 != nil || len(nonce) != 18 {
		return false
	}
	return hmac.Equal(mac, csrfMAC(key, nonce))
}

func csrfMAC(key, nonce []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("zeroid-csrf-v1"))
	m.Write(nonce)
	return m.Sum(nil)
}

// Recovery codes: 10 codes of 10 characters from Crockford's base32 alphabet
// (no i, l, o, u), shown as "xxxxx-xxxxx". 50 bits of entropy each.
const (
	RecoveryCodeCount = 10
	recoveryAlphabet  = "0123456789abcdefghjkmnpqrstvwxyz" // 32 distinct symbols
)

// NewRecoveryCodes returns plaintext codes (shown to the user exactly once)
// and their Argon2id hashes (stored).
func NewRecoveryCodes(ctx context.Context) (codes, hashes []string, err error) {
	for range RecoveryCodeCount {
		b := make([]byte, 10)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
		var sb strings.Builder
		for i, c := range b {
			if i == 5 {
				sb.WriteByte('-')
			}
			sb.WriteByte(recoveryAlphabet[int(c)%32]) // 256 % 32 == 0: no modulo bias
		}
		code := sb.String()
		h, err := Hash(ctx, NormalizeRecoveryCode(code), RecoveryParams)
		if err != nil {
			return nil, nil, err
		}
		codes, hashes = append(codes, code), append(hashes, h)
	}
	return codes, hashes, nil
}

// NormalizeRecoveryCode lowercases, strips separators/spaces and maps
// Crockford look-alikes (o->0, i/l->1) so users can type a code loosely.
func NormalizeRecoveryCode(code string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		switch r {
		case '-', ' ':
			return -1
		case 'o':
			return '0'
		case 'i', 'l':
			return '1'
		}
		return r
	}, code)
}
