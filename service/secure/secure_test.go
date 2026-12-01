package secure

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	ctx := context.Background()
	h, err := HashPassword(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected PHC string %q", h)
	}
	if err := Verify(ctx, "correct horse battery staple", h); err != nil {
		t.Fatalf("correct password rejected: %v", err)
	}
	if err := Verify(ctx, "wrong password!!", h); !errors.Is(err, ErrMismatch) {
		t.Fatalf("wrong password: got %v, want ErrMismatch", err)
	}
	h2, _ := HashPassword(ctx, "correct horse battery staple")
	if h == h2 {
		t.Fatal("two hashes of the same password must differ (random salt)")
	}
}

func TestVerifyRejectsMalformedAndHostileHashes(t *testing.T) {
	ctx := context.Background()
	for _, h := range []string{
		"", "plaintext", "$2b$10$bcrypt", "$argon2i$v=19$m=65536,t=3,p=2$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=99999999,t=3,p=2$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", // memory bomb
		"$argon2id$v=19$m=65536,t=999,p=2$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",  // CPU bomb
	} {
		if err := Verify(ctx, "x", h); err == nil || errors.Is(err, ErrMismatch) {
			t.Errorf("hash %q: want malformed error, got %v", h, err)
		}
	}
}

// RFC 6238 Appendix B, SHA-1 secret "12345678901234567890" (8-digit values
// truncated to the last 6 digits).
func TestTOTPRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"} {
		if got := TOTPCode(secret, TOTPStep(time.Unix(unix, 0))); got != want {
			t.Errorf("T=%d: got %s want %s", unix, got, want)
		}
	}
}

func TestVerifyTOTPWindowAndStep(t *testing.T) {
	secret, _ := NewTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	cur := TOTPStep(now)
	for d := int64(-1); d <= 1; d++ {
		step, ok := VerifyTOTP(secret, TOTPCode(secret, cur+d), now)
		if !ok || step != cur+d {
			t.Errorf("offset %d: ok=%v step=%d", d, ok, step)
		}
	}
	if _, ok := VerifyTOTP(secret, TOTPCode(secret, cur+2), now); ok {
		t.Error("code two steps ahead must be rejected")
	}
	if _, ok := VerifyTOTP(secret, TOTPCode(secret, cur-2), now); ok {
		t.Error("code two steps old must be rejected")
	}
	if _, ok := VerifyTOTP(secret, "12345", now); ok {
		t.Error("5-digit code accepted")
	}
}

func testKey(t *testing.T) []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKeyringSealOpenBindsUser(t *testing.T) {
	kr, err := NewKeyring(map[int16][]byte{1: testKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	ct, nonce, ver, err := kr.Seal([]byte("totp-secret"), []byte("user-a"))
	if err != nil {
		t.Fatal(err)
	}
	if len(nonce) != 12 || ver != 1 || len(ct) <= 16 {
		t.Fatalf("nonce=%d ver=%d ct=%d", len(nonce), ver, len(ct))
	}
	pt, err := kr.Open(ct, nonce, []byte("user-a"), ver)
	if err != nil || string(pt) != "totp-secret" {
		t.Fatalf("open: %q %v", pt, err)
	}
	if _, err := kr.Open(ct, nonce, []byte("user-b"), ver); err == nil {
		t.Fatal("ciphertext moved to another user must not decrypt")
	}
	ct[0] ^= 1
	if _, err := kr.Open(ct, nonce, []byte("user-a"), ver); err == nil {
		t.Fatal("tampered ciphertext must not decrypt")
	}
}

func TestKeyringRotation(t *testing.T) {
	k1, k2 := testKey(t), testKey(t)
	old, _ := NewKeyring(map[int16][]byte{1: k1})
	ct, nonce, ver, _ := old.Seal([]byte("s"), []byte("u"))
	rotated, _ := NewKeyring(map[int16][]byte{1: k1, 2: k2})
	if _, err := rotated.Open(ct, nonce, []byte("u"), ver); err != nil {
		t.Fatalf("old version must still open after rotation: %v", err)
	}
	if _, _, v, _ := rotated.Seal([]byte("s"), []byte("u")); v != 2 {
		t.Fatalf("new secrets must use newest key, got v%d", v)
	}
}

func TestLoadKeyringRefusesWorldReadable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "totp.keys")
	if err := os.WriteFile(p, []byte("1 "+strings.Repeat("A", 43)+"=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyring(p); err == nil {
		t.Fatal("world-readable keyring must be refused")
	}
	_ = os.Chmod(p, 0o600)
	if _, err := LoadKeyring(p); err != nil {
		t.Fatalf("0600 keyring: %v", err)
	}
}

func TestTokens(t *testing.T) {
	raw, hash, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 43 || len(hash) != 32 || string(HashToken(raw)) != string(hash) {
		t.Fatalf("raw=%d hash=%d", len(raw), len(hash))
	}
	raw2, _, _ := NewToken()
	if raw == raw2 {
		t.Fatal("tokens must be unique")
	}
}

func TestCSRFTokens(t *testing.T) {
	key, other := testKey(t), testKey(t)
	tok, err := NewCSRFToken(key)
	if err != nil {
		t.Fatal(err)
	}
	if !ValidCSRFToken(key, tok) {
		t.Fatal("own token rejected")
	}
	if ValidCSRFToken(other, tok) {
		t.Fatal("token accepted under a different key")
	}
	for _, bad := range []string{"", "abc", tok + "x", "x" + tok, strings.Replace(tok, ".", "", 1)} {
		if ValidCSRFToken(key, bad) {
			t.Errorf("forged token %q accepted", bad)
		}
	}
}

func TestRecoveryCodes(t *testing.T) {
	ctx := context.Background()
	codes, hashes, err := NewRecoveryCodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != RecoveryCodeCount || len(hashes) != RecoveryCodeCount {
		t.Fatalf("got %d codes", len(codes))
	}
	seen := map[string]bool{}
	for i, c := range codes {
		if len(c) != 11 || c[5] != '-' || seen[c] {
			t.Fatalf("bad or duplicate code %q", c)
		}
		seen[c] = true
		if err := Verify(ctx, NormalizeRecoveryCode(strings.ToUpper(strings.ReplaceAll(c, "-", " "))), hashes[i]); err != nil {
			t.Fatalf("code %q does not verify when typed loosely: %v", c, err)
		}
	}
	if NormalizeRecoveryCode("AbOiL-12345") != "ab011"+"12345" {
		t.Fatalf("normalize: %q", NormalizeRecoveryCode("AbOiL-12345"))
	}
}
