// Package crypto implements forensic chain-of-custody primitives using Go stdlib:
// 1. AES-256-GCM envelope encryption for Content-Addressed Store (CAS) snapshots containing PII/secrets.
// 2. Ed25519 digital signatures for CAS blobs, Memory WAL records, and exported Markdown reports.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	// ErrInvalidEncryptionKey indicates the provided symmetric key is not 32 bytes (256 bits).
	ErrInvalidEncryptionKey = errors.New("aes-256-gcm key must be exactly 32 bytes (64 hex chars or base64)")
	// ErrDecryptionFailed indicates ciphertext authentication or envelope unwrapping failed.
	ErrDecryptionFailed = errors.New("forensic integrity violation: aes-256-gcm authentication failed")
	// ErrInvalidSignature indicates an Ed25519 chain-of-custody signature failed verification.
	ErrInvalidSignature = errors.New("forensic chain-of-custody violation: ed25519 signature verification failed")
)

// EncryptedEnvelope wraps an encrypted CAS snapshot using envelope encryption (KEK wraps per-blob DEK).
type EncryptedEnvelope struct {
	Schema          string `json:"schema"`           // "dfir.cas.enc.v1"
	KeyID           string `json:"key_id"`           // Identifier/fingerprint of master KEK
	PlaintextSHA256 string `json:"plaintext_sha256"` // Bound into GCM AAD
	WrappedDEKNonce string `json:"wrapped_dek_nonce"`
	WrappedDEK      string `json:"wrapped_dek"`
	DataNonce       string `json:"data_nonce"`
	Ciphertext      string `json:"ciphertext"`
}

// EnvelopeCipher performs AES-256-GCM envelope encryption and authenticated decryption.
type EnvelopeCipher struct {
	kek   []byte
	keyID string
}

// NewEnvelopeCipher constructs an EnvelopeCipher from a 32-byte raw key.
func NewEnvelopeCipher(rawKey []byte) (*EnvelopeCipher, error) {
	if len(rawKey) != 32 {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidEncryptionKey, len(rawKey))
	}
	cp := make([]byte, 32)
	copy(cp, rawKey)
	sum := sha256.Sum256(cp)
	return &EnvelopeCipher{
		kek:   cp,
		keyID: "kek-sha256-" + hex.EncodeToString(sum[:6]),
	}, nil
}

// ParseSymmetricKey parses a 32-byte key from 64-char hex or base64 text.
func ParseSymmetricKey(encoded string) ([]byte, error) {
	s := strings.TrimSpace(encoded)
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, ErrInvalidEncryptionKey
}

// GenerateSymmetricKeyHex generates a cryptographically random 32-byte key encoded as 64-char hex.
func GenerateSymmetricKeyHex() (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// KeyID returns the short fingerprint of the active master KEK.
func (e *EnvelopeCipher) KeyID() string {
	return e.keyID
}

// Encrypt encrypts plaintext with a fresh random 256-bit DEK and binds plaintextSHA256 as GCM AAD.
func (e *EnvelopeCipher) Encrypt(plaintext []byte, plaintextSHA256 string) ([]byte, error) {
	dek := make([]byte, 32)
	defer clear(dek) // Zeroize ephemeral DEK from heap memory after wrapping
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("generate dek: %w", err)
	}

	aad := []byte("dfir.cas.v1:" + plaintextSHA256)

	// Encrypt payload with per-object DEK.
	dataGCM, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	dataNonce := make([]byte, dataGCM.NonceSize())
	if _, err := io.ReadFull(rand.Reader, dataNonce); err != nil {
		return nil, err
	}
	ciphertext := dataGCM.Seal(nil, dataNonce, plaintext, aad)

	// Wrap DEK with Master KEK, also binding aad so DEKs cannot be transplanted across objects.
	kekGCM, err := newGCM(e.kek)
	if err != nil {
		return nil, err
	}
	dekNonce := make([]byte, kekGCM.NonceSize())
	if _, err := io.ReadFull(rand.Reader, dekNonce); err != nil {
		return nil, err
	}
	wrappedDEK := kekGCM.Seal(nil, dekNonce, dek, aad)

	env := EncryptedEnvelope{
		Schema:          "dfir.cas.enc.v1",
		KeyID:           e.keyID,
		PlaintextSHA256: plaintextSHA256,
		WrappedDEKNonce: base64.StdEncoding.EncodeToString(dekNonce),
		WrappedDEK:      base64.StdEncoding.EncodeToString(wrappedDEK),
		DataNonce:       base64.StdEncoding.EncodeToString(dataNonce),
		Ciphertext:      base64.StdEncoding.EncodeToString(ciphertext),
	}
	return json.Marshal(env)
}

// Decrypt unwraps the DEK and authenticates + decrypts the payload, verifying plaintextSHA256 via GCM AAD.
func (e *EnvelopeCipher) Decrypt(envelopeBytes []byte, expectedPlaintextSHA256 string) ([]byte, error) {
	var env EncryptedEnvelope
	if err := json.Unmarshal(envelopeBytes, &env); err != nil {
		return nil, fmt.Errorf("decode encrypted envelope: %w", err)
	}
	if env.Schema != "dfir.cas.enc.v1" {
		return nil, fmt.Errorf("unsupported encrypted envelope schema %q", env.Schema)
	}
	if expectedPlaintextSHA256 != "" && env.PlaintextSHA256 != expectedPlaintextSHA256 {
		return nil, fmt.Errorf("%w: envelope digest mismatch", ErrDecryptionFailed)
	}

	aad := []byte("dfir.cas.v1:" + env.PlaintextSHA256)

	dekNonce, err := base64.StdEncoding.DecodeString(env.WrappedDEKNonce)
	if err != nil {
		return nil, err
	}
	wrappedDEK, err := base64.StdEncoding.DecodeString(env.WrappedDEK)
	if err != nil {
		return nil, err
	}
	dataNonce, err := base64.StdEncoding.DecodeString(env.DataNonce)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, err
	}

	kekGCM, err := newGCM(e.kek)
	if err != nil {
		return nil, err
	}
	if len(dekNonce) != kekGCM.NonceSize() {
		return nil, fmt.Errorf("%w: invalid wrapped_dek_nonce length %d (expected %d)", ErrDecryptionFailed, len(dekNonce), kekGCM.NonceSize())
	}
	dek, err := kekGCM.Open(nil, dekNonce, wrappedDEK, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: unwrap dek failed (%w)", ErrDecryptionFailed, err)
	}
	defer clear(dek) // Zeroize unwrapped DEK from heap memory after decryption
	if len(dek) != 32 {
		return nil, fmt.Errorf("%w: invalid unwrapped dek length %d (expected 32)", ErrDecryptionFailed, len(dek))
	}

	dataGCM, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	if len(dataNonce) != dataGCM.NonceSize() {
		return nil, fmt.Errorf("%w: invalid data_nonce length %d (expected %d)", ErrDecryptionFailed, len(dataNonce), dataGCM.NonceSize())
	}
	plaintext, err := dataGCM.Open(nil, dataNonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: payload gcm open failed (%w)", ErrDecryptionFailed, err)
	}
	return plaintext, nil
}

// IsEncryptedEnvelope inspects raw JSON bytes to check if their top-level schema is "dfir.cas.enc.v1".
func IsEncryptedEnvelope(data []byte) bool {
	var hdr struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(data, &hdr); err != nil {
		return false
	}
	return hdr.Schema == "dfir.cas.enc.v1"
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SignatureManifest is a detached or embedded Ed25519 signature attesting to a forensic artifact.
type SignatureManifest struct {
	Schema       string    `json:"schema"`          // "dfir.sig.ed25519.v1"
	ArtifactKind string    `json:"artifact_kind"`   // "cas_snapshot", "wal_record", "markdown_report"
	ArtifactHash string    `json:"artifact_sha256"` // Hex SHA-256 of canonical payload
	SignerKeyID  string    `json:"signer_key_id"`
	PublicKeyHex string    `json:"public_key_hex"`
	SignedAt     time.Time `json:"signed_at"`
	SignatureB64 string    `json:"signature_b64"`
}

// Signer signs and verifies forensic artifacts using Ed25519.
type Signer struct {
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	keyID string
}

// GenerateSigner creates a fresh Ed25519 keypair.
func GenerateSigner() (*Signer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return newSignerFromKeys(priv, pub), nil
}

// LoadOrCreateSigner loads an Ed25519 keypair from keyDir/collector.ed25519.{key,pub},
// generating and saving a new keypair if none exists yet.
func LoadOrCreateSigner(keyDir string) (*Signer, error) {
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create key dir: %w", err)
	}
	privPath := filepath.Join(keyDir, "collector.ed25519.key")
	pubPath := filepath.Join(keyDir, "collector.ed25519.pub")

	if privHex, err := os.ReadFile(privPath); err == nil {
		rawPriv, decErr := hex.DecodeString(strings.TrimSpace(string(privHex)))
		if decErr != nil || len(rawPriv) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid ed25519 private key in %s", privPath)
		}
		priv := ed25519.PrivateKey(rawPriv)
		pub := priv.Public().(ed25519.PublicKey)
		return newSignerFromKeys(priv, pub), nil
	}

	signer, err := GenerateSigner()
	if err != nil {
		return nil, err
	}
	// Write full key to a 0600 temp file and publish via POSIX os.Link (atomic & EEXIST-safe)
	// so concurrent store.Open callers never observe a partially-written 0-byte key file.
	tmp, err := os.CreateTemp(keyDir, ".tmp-ed25519-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	_ = os.Chmod(tmpPath, 0o600)
	_, writeErr := tmp.WriteString(hex.EncodeToString(signer.priv) + "\n")
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(tmpPath)
		if writeErr != nil {
			return nil, writeErr
		}
		if syncErr != nil {
			return nil, syncErr
		}
		return nil, closeErr
	}

	linkErr := os.Link(tmpPath, privPath)
	_ = os.Remove(tmpPath)
	if linkErr != nil {
		if errors.Is(linkErr, os.ErrExist) {
			privHex, readErr := os.ReadFile(privPath)
			if readErr != nil {
				return nil, readErr
			}
			return LoadSignerFromPrivateHex(string(privHex))
		}
		return nil, linkErr
	}
	if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(signer.pub)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return signer, nil
}

// LoadSignerFromPrivateHex constructs a Signer from a 128-char hex Ed25519 private key
// (e.g., injected via DFIR_SIGNING_PRIVATE_KEY from an external secrets manager / KMS).
func LoadSignerFromPrivateHex(privHex string) (*Signer, error) {
	rawPriv, err := hex.DecodeString(strings.TrimSpace(privHex))
	if err != nil || len(rawPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key hex")
	}
	priv := ed25519.PrivateKey(rawPriv)
	pub := priv.Public().(ed25519.PublicKey)
	return newSignerFromKeys(priv, pub), nil
}

// NewVerifierOnly constructs a verification-only Signer from a 32-byte hex public key.
func NewVerifierOnly(pubHex string) (*Signer, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key hex")
	}
	return newSignerFromKeys(nil, ed25519.PublicKey(raw)), nil
}

func newSignerFromKeys(priv ed25519.PrivateKey, pub ed25519.PublicKey) *Signer {
	sum := sha256.Sum256(pub)
	return &Signer{
		priv:  priv,
		pub:   pub,
		keyID: "ed25519-" + hex.EncodeToString(sum[:6]),
	}
}

// KeyID returns the short key identifier derived from the Ed25519 public key.
func (s *Signer) KeyID() string { return s.keyID }

// PublicKeyHex returns the hex-encoded 32-byte Ed25519 public key.
func (s *Signer) PublicKeyHex() string { return hex.EncodeToString(s.pub) }

// CanSign reports whether a private key is loaded.
func (s *Signer) CanSign() bool { return len(s.priv) == ed25519.PrivateKeySize }

// SignHash produces a SignatureManifest over (artifactKind, artifactSHA256).
func (s *Signer) SignHash(artifactKind, artifactSHA256 string, now time.Time) (SignatureManifest, error) {
	if !s.CanSign() {
		return SignatureManifest{}, errors.New("signer has no private key loaded")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	msg := canonicalSignPayload(artifactKind, artifactSHA256)
	sig := ed25519.Sign(s.priv, msg)
	return SignatureManifest{
		Schema:       "dfir.sig.ed25519.v1",
		ArtifactKind: artifactKind,
		ArtifactHash: artifactSHA256,
		SignerKeyID:  s.keyID,
		PublicKeyHex: hex.EncodeToString(s.pub),
		SignedAt:     now,
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// SignDetachedString returns a compact "keyID:pubHex:sigB64" string for inline SQLite WAL rows.
func (s *Signer) SignDetachedString(artifactKind, artifactSHA256 string) (string, error) {
	m, err := s.SignHash(artifactKind, artifactSHA256, time.Now().UTC())
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s:%s:%s", m.SignerKeyID, m.PublicKeyHex, m.SignatureB64), nil
}

// VerifyDetachedString verifies a "keyID:pubHex:sigB64" compact signature against artifactKind and artifactSHA256.
func VerifyDetachedString(compactSig, artifactKind, artifactSHA256, expectedPubHex string) error {
	parts := strings.Split(strings.TrimSpace(compactSig), ":")
	if len(parts) != 3 {
		return fmt.Errorf("%w: malformed compact signature", ErrInvalidSignature)
	}
	keyID, pubHex, sigB64 := parts[0], parts[1], parts[2]
	if expectedPubHex != "" && !strings.EqualFold(pubHex, expectedPubHex) {
		return fmt.Errorf("%w: public key mismatch (got %s, expected %s)", ErrInvalidSignature, pubHex, expectedPubHex)
	}
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid public key", ErrInvalidSignature)
	}
	expectedKeyID := deriveEd25519KeyID(pubBytes)
	if keyID != expectedKeyID {
		return fmt.Errorf("%w: signer key_id mismatch (got %s, expected %s)", ErrInvalidSignature, keyID, expectedKeyID)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature bytes", ErrInvalidSignature)
	}
	msg := canonicalSignPayload(artifactKind, artifactSHA256)
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sigBytes) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyManifest verifies a SignatureManifest and checks expectedHash (and optional trustedPubHex).
func VerifyManifest(m SignatureManifest, expectedKind, expectedHash, trustedPubHex string) error {
	if m.Schema != "dfir.sig.ed25519.v1" {
		return fmt.Errorf("%w: unsupported signature schema %q", ErrInvalidSignature, m.Schema)
	}
	if m.ArtifactKind != expectedKind || m.ArtifactHash != expectedHash {
		return fmt.Errorf("%w: manifest target mismatch", ErrInvalidSignature)
	}
	if trustedPubHex != "" && !strings.EqualFold(m.PublicKeyHex, trustedPubHex) {
		return fmt.Errorf("%w: untrusted signer public key %s", ErrInvalidSignature, m.PublicKeyHex)
	}
	pubBytes, err := hex.DecodeString(m.PublicKeyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: bad public key in manifest", ErrInvalidSignature)
	}
	expectedKeyID := deriveEd25519KeyID(pubBytes)
	if m.SignerKeyID != expectedKeyID {
		return fmt.Errorf("%w: manifest signer_key_id mismatch (got %s, expected %s)", ErrInvalidSignature, m.SignerKeyID, expectedKeyID)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(m.SignatureB64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: bad signature in manifest", ErrInvalidSignature)
	}
	msg := canonicalSignPayload(m.ArtifactKind, m.ArtifactHash)
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sigBytes) {
		return ErrInvalidSignature
	}
	return nil
}

func deriveEd25519KeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return "ed25519-" + hex.EncodeToString(sum[:6])
}

func canonicalSignPayload(kind, sha256Hex string) []byte {
	return []byte("dfir.sig.ed25519.v1|" + kind + "|" + strings.ToLower(strings.TrimSpace(sha256Hex)))
}
