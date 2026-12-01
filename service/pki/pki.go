// Package pki is ZeroID's private certificate authority (Saphal — X.509 /
// mTLS). It issues the certificates that services use to prove who they are
// to each other: the ZeroID server certificate, and client certificates for
// registered parties (the Next.js portal, admin tooling).
//
// Design:
//   - ECDSA P-256 keys, SHA-256 signatures, random 128-bit serials.
//   - The root CA key never leaves the CA machine and is stored encrypted:
//     AES-256-GCM under a key derived from an operator passphrase with
//     Argon2id. Services only ever receive the root *certificate*.
//   - Leaf certificates are short-lived (default 90 days) and restricted to
//     one purpose (serverAuth or clientAuth).
//   - Revocation is immediate through the service_parties registry (a cert
//     is only honoured while its fingerprint is registered and unrevoked).
package pki

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	RootCertFile = "root.crt"
	RootKeyFile  = "root.key.enc"

	encryptedKeyPEMType = "ZEROID ENCRYPTED PRIVATE KEY"
	minPassphraseLen    = 16
)

// Argon2id parameters for the CA key-encryption key.
const (
	kdfMemoryKiB = 128 * 1024
	kdfTime      = 4
	kdfThreads   = 4
)

// Kind is the purpose a leaf certificate is restricted to.
type Kind string

const (
	KindServer Kind = "server"
	KindClient Kind = "client"
)

// InitCA creates a new root CA in dir. It refuses to overwrite an existing one.
func InitCA(dir, commonName string, passphrase []byte, validity time.Duration) (*x509.Certificate, error) {
	if len(passphrase) < minPassphraseLen {
		return nil, fmt.Errorf("pki: CA passphrase must be at least %d characters", minPassphraseLen)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, RootKeyFile)); err == nil {
		return nil, errors.New("pki: a CA already exists in " + dir)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"ZeroT"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0, // can only sign leaves, never another CA
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	encKey, err := encryptKey(keyDER, passphrase)
	if err != nil {
		return nil, err
	}
	if err := writeFile(filepath.Join(dir, RootKeyFile), encKey, 0o600); err != nil {
		return nil, err
	}
	if err := writeFile(filepath.Join(dir, RootCertFile), pemEncode("CERTIFICATE", der), 0o644); err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// CA is an unlocked certificate authority able to sign leaves.
type CA struct {
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// LoadCA unlocks the CA in dir with the passphrase.
func LoadCA(dir string, passphrase []byte) (*CA, error) {
	cert, err := LoadCertificate(filepath.Join(dir, RootCertFile))
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, RootKeyFile))
	if err != nil {
		return nil, err
	}
	keyDER, err := decryptKey(raw, passphrase)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("pki: CA key does not match CA certificate")
	}
	return &CA{Cert: cert, key: key}, nil
}

// IssueRequest describes a leaf certificate.
type IssueRequest struct {
	Kind     Kind
	Name     string   // CommonName; for clients this is the party name
	DNSNames []string // server certificates
	IPs      []net.IP // server certificates
	Validity time.Duration
}

// Issue creates a fresh key pair and a certificate signed by the CA. It
// returns PEM-encoded certificate and (unencrypted, PKCS#8) private key.
func (ca *CA) Issue(req IssueRequest) (certPEM, keyPEM []byte, cert *x509.Certificate, err error) {
	if req.Name == "" {
		return nil, nil, nil, errors.New("pki: name is required")
	}
	if req.Validity <= 0 || req.Validity > 398*24*time.Hour {
		return nil, nil, nil, errors.New("pki: validity must be between 1s and 398 days")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	notAfter := now.Add(req.Validity)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: req.Name, Organization: []string{"ZeroT"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	switch req.Kind {
	case KindServer:
		if len(req.DNSNames) == 0 && len(req.IPs) == 0 {
			return nil, nil, nil, errors.New("pki: server certificates need at least one DNS name or IP")
		}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames, tmpl.IPAddresses = req.DNSNames, req.IPs
	case KindClient:
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	default:
		return nil, nil, nil, fmt.Errorf("pki: unknown kind %q", req.Kind)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return pemEncode("CERTIFICATE", der), pemEncode("PRIVATE KEY", keyDER), cert, nil
}

// Fingerprint is the SHA-256 of a certificate's DER bytes. This is what the
// service_parties registry stores.
func Fingerprint(cert *x509.Certificate) []byte {
	sum := sha256.Sum256(cert.Raw)
	return sum[:]
}

// FingerprintHex formats a fingerprint for humans.
func FingerprintHex(cert *x509.Certificate) string { return hex.EncodeToString(Fingerprint(cert)) }

// LoadCertificate reads one PEM certificate.
func LoadCertificate(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("pki: %s is not a PEM certificate", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

// WriteFile writes a file with the given permissions without overwriting.
func WriteFile(path string, data []byte, perm os.FileMode) error { return writeFile(path, data, perm) }

func writeFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

func pemEncode(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

// encryptKey seals a PKCS#8 key: AES-256-GCM, key = Argon2id(passphrase, salt).
// The KDF parameters travel in PEM headers and are authenticated as AAD.
func encryptKey(keyDER, passphrase []byte) ([]byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	headers := map[string]string{
		"KDF":    "argon2id",
		"Salt":   hex.EncodeToString(salt),
		"M":      strconv.Itoa(kdfMemoryKiB),
		"T":      strconv.Itoa(kdfTime),
		"P":      strconv.Itoa(kdfThreads),
		"Cipher": "AES-256-GCM",
	}
	aead, err := kekAEAD(passphrase, salt, kdfMemoryKiB, kdfTime, kdfThreads)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	headers["Nonce"] = hex.EncodeToString(nonce)
	ct := aead.Seal(nil, nonce, keyDER, aad(headers))
	return pem.EncodeToMemory(&pem.Block{Type: encryptedKeyPEMType, Headers: headers, Bytes: ct}), nil
}

func decryptKey(raw, passphrase []byte) ([]byte, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != encryptedKeyPEMType || block.Headers["KDF"] != "argon2id" || block.Headers["Cipher"] != "AES-256-GCM" {
		return nil, errors.New("pki: unrecognised CA key file")
	}
	salt, err1 := hex.DecodeString(block.Headers["Salt"])
	nonce, err2 := hex.DecodeString(block.Headers["Nonce"])
	m, err3 := strconv.Atoi(block.Headers["M"])
	t, err4 := strconv.Atoi(block.Headers["T"])
	p, err5 := strconv.Atoi(block.Headers["P"])
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil || m < 64*1024 || m > 1024*1024 || t < 1 || t > 20 || p < 1 || p > 16 {
		return nil, errors.New("pki: malformed CA key file")
	}
	aead, err := kekAEAD(passphrase, salt, m, t, p)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, errors.New("pki: malformed CA key file")
	}
	pt, err := aead.Open(nil, nonce, block.Bytes, aad(block.Headers))
	if err != nil {
		return nil, errors.New("pki: wrong passphrase or tampered CA key file")
	}
	return pt, nil
}

func kekAEAD(passphrase, salt []byte, m, t, p int) (cipher.AEAD, error) {
	kek := argon2.IDKey(passphrase, salt, uint32(t), uint32(m), uint8(p), 32)
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func aad(h map[string]string) []byte {
	return []byte("zeroid-ca-key-v1|" + h["KDF"] + "|" + h["Salt"] + "|" + h["M"] + "|" + h["T"] + "|" + h["P"] + "|" + h["Cipher"])
}
