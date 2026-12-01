// Package secure holds ZeroID's cryptographic primitives (Saphal — core and
// cryptographic identity management):
//
//   - Argon2id password and recovery-code hashing (PHC strings)
//   - AES-256-GCM sealing of TOTP secrets, with the key kept outside the DB
//   - RFC 6238 TOTP generation/verification returning the matched time step
//     so the store can enforce replay protection
//   - random single-use tokens that are stored only as SHA-256 hashes
//
// Only the Go standard library and golang.org/x/crypto are used.
package secure

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params are Argon2id cost parameters.
type Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
	KeyLen    uint32
	SaltLen   int
}

var (
	// PasswordParams: 64 MiB, 3 passes. Above the OWASP minimum
	// (19 MiB, t=2, p=1) and deliberately expensive per guess.
	PasswordParams = Params{MemoryKiB: 64 * 1024, Time: 3, Threads: 2, KeyLen: 32, SaltLen: 16}
	// RecoveryParams: recovery codes already carry ~50 bits of entropy and up
	// to 10 are checked per attempt, so the OWASP-minimum profile is used.
	RecoveryParams = Params{MemoryKiB: 19 * 1024, Time: 2, Threads: 1, KeyLen: 32, SaltLen: 16}
)

// ErrMismatch is returned when a password/code does not match its hash.
var ErrMismatch = errors.New("secure: hash mismatch")

// hashSlots bounds how many Argon2id computations run at once, so a flood of
// login requests cannot exhaust memory (each password hash uses 64 MiB).
var hashSlots = make(chan struct{}, 4)

func acquire(ctx context.Context) error {
	select {
	case hashSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func release() { <-hashSlots }

// HashPassword returns an Argon2id PHC string for password.
func HashPassword(ctx context.Context, password string) (string, error) {
	return Hash(ctx, password, PasswordParams)
}

// Hash returns an Argon2id PHC string ("$argon2id$v=19$m=..,t=..,p=..$salt$key").
func Hash(ctx context.Context, secret string, p Params) (string, error) {
	salt := make([]byte, p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if err := acquire(ctx); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(secret), salt, p.Time, p.MemoryKiB, p.Threads, p.KeyLen)
	release()
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.MemoryKiB, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// Verify checks secret against an Argon2id PHC string in constant time.
// It returns ErrMismatch for a wrong secret and another error for a
// malformed hash.
func Verify(ctx context.Context, secret, phc string) error {
	p, salt, want, err := parsePHC(phc)
	if err != nil {
		return err
	}
	if err := acquire(ctx); err != nil {
		return err
	}
	got := argon2.IDKey([]byte(secret), salt, p.Time, p.MemoryKiB, p.Threads, uint32(len(want)))
	release()
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrMismatch
	}
	return nil
}

// dummyHash is verified against when an account does not exist, so a login
// for an unknown email costs the same time as one for a real account
// (prevents user enumeration through response timing).
var dummyHash = func() string {
	h, err := Hash(context.Background(), "zeroid-dummy-password-for-timing", PasswordParams)
	if err != nil {
		panic(err)
	}
	return h
}()

// BurnTime spends one password-verification worth of work.
func BurnTime(ctx context.Context, password string) { _ = Verify(ctx, password, dummyHash) }

func parsePHC(phc string) (Params, []byte, []byte, error) {
	bad := errors.New("secure: malformed argon2id hash")
	parts := strings.Split(phc, "$")
	// "", "argon2id", "v=19", "m=..,t=..,p=..", salt, key
	if len(parts) != 6 || parts[1] != "argon2id" {
		return Params{}, nil, nil, bad
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return Params{}, nil, nil, bad
	}
	var p Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.MemoryKiB, &p.Time, &p.Threads); err != nil {
		return Params{}, nil, nil, bad
	}
	// Refuse absurd parameters from a tampered hash (DoS guard).
	if p.MemoryKiB < 8*1024 || p.MemoryKiB > 256*1024 || p.Time < 1 || p.Time > 10 || p.Threads < 1 || p.Threads > 16 {
		return Params{}, nil, nil, bad
	}
	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return Params{}, nil, nil, bad
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return Params{}, nil, nil, bad
	}
	return p, salt, key, nil
}
