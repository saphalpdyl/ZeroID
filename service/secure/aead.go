package secure

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Keyring holds the AES-256-GCM keys that protect TOTP secrets at rest.
// The keys are loaded from a file at startup and are never written to the
// database (slide 9: "keys never in the database"). Each ciphertext records
// the key version that sealed it, so keys can be rotated: add a new line with
// a higher version, and new secrets use it while old ones still decrypt.
type Keyring struct {
	active int16
	aeads  map[int16]cipher.AEAD
}

// LoadKeyring reads a key file with one "<version> <base64 32-byte key>" per
// line. Blank lines and lines starting with # are ignored. The highest
// version becomes the active key. The file must not be group/world readable.
func LoadKeyring(path string) (*Keyring, error) {
	if err := checkPrivateFile(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("secure: open keyring: %w", err)
	}
	defer f.Close()
	kr := &Keyring{aeads: map[int16]cipher.AEAD{}}
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		if len(fields) != 2 {
			return nil, fmt.Errorf("secure: keyring line %d: want \"<version> <base64 key>\"", line)
		}
		v, err := strconv.ParseInt(fields[0], 10, 16)
		if err != nil || v < 1 {
			return nil, fmt.Errorf("secure: keyring line %d: bad version", line)
		}
		key, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("secure: keyring line %d: key must be 32 bytes, base64", line)
		}
		if err := kr.add(int16(v), key); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(kr.aeads) == 0 {
		return nil, errors.New("secure: keyring is empty")
	}
	return kr, nil
}

// NewKeyring builds a keyring from raw keys (tests, tooling).
func NewKeyring(keys map[int16][]byte) (*Keyring, error) {
	kr := &Keyring{aeads: map[int16]cipher.AEAD{}}
	for v, k := range keys {
		if err := kr.add(v, k); err != nil {
			return nil, err
		}
	}
	if len(kr.aeads) == 0 {
		return nil, errors.New("secure: keyring is empty")
	}
	return kr, nil
}

func (kr *Keyring) add(version int16, key []byte) error {
	if len(key) != 32 {
		return errors.New("secure: AES-256 key must be 32 bytes")
	}
	if _, dup := kr.aeads[version]; dup {
		return fmt.Errorf("secure: duplicate key version %d", version)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	kr.aeads[version] = aead
	if version > kr.active {
		kr.active = version
	}
	return nil
}

// Seal encrypts plaintext with the active key. The additional data binds the
// ciphertext to its owner (we pass the user ID), so copying one user's
// encrypted secret onto another user's row makes decryption fail.
func (kr *Keyring) Seal(plaintext, additionalData []byte) (ciphertext, nonce []byte, version int16, err error) {
	aead := kr.aeads[kr.active]
	nonce = make([]byte, aead.NonceSize()) // 12 bytes, random per message
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, 0, err
	}
	return aead.Seal(nil, nonce, plaintext, additionalData), nonce, kr.active, nil
}

// Open decrypts and authenticates a ciphertext produced by Seal.
func (kr *Keyring) Open(ciphertext, nonce, additionalData []byte, version int16) ([]byte, error) {
	aead, ok := kr.aeads[version]
	if !ok {
		return nil, fmt.Errorf("secure: unknown key version %d", version)
	}
	if len(nonce) != aead.NonceSize() {
		return nil, errors.New("secure: bad nonce length")
	}
	pt, err := aead.Open(nil, nonce, ciphertext, additionalData)
	if err != nil {
		return nil, errors.New("secure: decryption failed")
	}
	return pt, nil
}

// LoadKeyFile reads a single base64-encoded 32-byte key from a private file.
func LoadKeyFile(path string) ([]byte, error) {
	if err := checkPrivateFile(path); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("secure: read key: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("secure: %s must hold a base64 32-byte key", path)
	}
	return key, nil
}

// checkPrivateFile refuses key files that other users on the machine can read.
func checkPrivateFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("secure: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("secure: %s is accessible by group/others (mode %v); run chmod 600", path, info.Mode().Perm())
	}
	return nil
}
