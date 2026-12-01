// Package store implements the forensic evidence persistence layer:
//  1. Immutable Content-Addressed Store (CAS) with pluggable FS/S3 backends, optional AES-256-GCM
//     envelope encryption, and Ed25519 chain-of-custody signatures
//  2. SQLite OpenTelemetry Span Store (otel_spans)
//  3. Append-Only Cryptographically Hash-Chained & Ed25519-Signed Memory Write-Ahead Log (memory_wal)
package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/schema"
)

const (
	casURIPrefix    = "cas://sha256/"
	casEncURIPrefix = "cas+enc://sha256/"
)

var (
	// ErrCASNotFound indicates the requested cas://sha256/<hex> artifact does not exist.
	ErrCASNotFound = errors.New("cas snapshot not found")
	// ErrTamperedCASBlob indicates the stored CAS file failed SHA-256 or Ed25519 verification.
	ErrTamperedCASBlob = errors.New("forensic integrity violation: cas blob verification failed")
	// ErrReadOnlyStore indicates a write was attempted on a verifier-only store without a private signing key.
	ErrReadOnlyStore = errors.New("forensic store is verifier-only (read-only): private signing key not loaded")
)

// CASOptions configures encryption, signing, and backing object storage for CAS.
type CASOptions struct {
	Backend ObjectBackend
	Cipher  *crypto.EnvelopeCipher
	KMS     *crypto.KMSEnvelopeCipher
	Signer  *crypto.Signer
}

// CAS provides an immutable, content-addressed JSON object store over FS or S3.
type CAS struct {
	mu      sync.RWMutex
	backend ObjectBackend
	cipher  *crypto.EnvelopeCipher
	kms     *crypto.KMSEnvelopeCipher
	signer  *crypto.Signer
}

// NewCAS initializes a local filesystem content-addressed store rooted at rootDir.
func NewCAS(rootDir string) (*CAS, error) {
	fsBack, err := NewFSObjectBackend(rootDir)
	if err != nil {
		return nil, err
	}
	return NewCASWithOptions(CASOptions{Backend: fsBack})
}

// NewCASWithOptions constructs a CAS with custom ObjectBackend, AES-256-GCM cipher, and Ed25519 signer.
func NewCASWithOptions(opts CASOptions) (*CAS, error) {
	if opts.Backend == nil {
		return nil, errors.New("cas ObjectBackend is required")
	}
	return &CAS{
		backend: opts.Backend,
		cipher:  opts.Cipher,
		kms:     opts.KMS,
		signer:  opts.Signer,
	}, nil
}

// CanonicalJSON serializes v into canonical deterministic UTF-8 JSON bytes (sorted object keys,
// compact separators, no HTML escaping) and returns both the bytes and hex SHA-256 digest.
func CanonicalJSON(v any) ([]byte, string, error) {
	firstPass, err := json.Marshal(v)
	if err != nil {
		return nil, "", fmt.Errorf("marshal snapshot: %w", err)
	}

	var generic any
	dec := json.NewDecoder(strings.NewReader(string(firstPass)))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, "", fmt.Errorf("decode canonical intermediate: %w", err)
	}

	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		return nil, "", fmt.Errorf("encode canonical json: %w", err)
	}

	canonical := []byte(strings.TrimSuffix(buf.String(), "\n"))
	sum := sha256.Sum256(canonical)
	return canonical, hex.EncodeToString(sum[:]), nil
}

// PutSnapshot persists an immutable ContextSnapshot to CAS (encrypting with AES-256-GCM if configured
// and writing a detached Ed25519 signature manifest if a Signer is configured) and returns its URI.
func (c *CAS) PutSnapshot(snap schema.ContextSnapshot) (string, error) {
	if c.signer != nil && !c.signer.CanSign() {
		return "", ErrReadOnlyStore
	}
	if snap.SchemaVersion == "" {
		snap.SchemaVersion = "dfir.cas.v1"
	}
	plaintext, digest, err := CanonicalJSON(snap)
	if err != nil {
		return "", err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	ctx := context.Background()
	objKey := fmt.Sprintf("sha256/%s/%s.json", digest[:2], digest)
	sigKey := fmt.Sprintf("sha256/%s/%s.sig", digest[:2], digest)

	uriPrefix := casURIPrefix
	if c.cipher != nil || c.kms != nil {
		uriPrefix = casEncURIPrefix
	}

	// Deduplicate if blob already exists cleanly, propagating StatObject errors.
	exists, statErr := c.backend.StatObject(ctx, objKey)
	if statErr != nil {
		return "", fmt.Errorf("stat cas object %s: %w", objKey, statErr)
	}
	if exists {
		_, isEncrypted, verifyErr := c.readAndVerifyWithMetaLocked(ctx, objKey, sigKey, digest)
		if verifyErr != nil {
			return "", verifyErr
		}
		if isEncrypted {
			return casEncURIPrefix + digest, nil
		}
		return casURIPrefix + digest, nil
	}

	payloadToStore := plaintext
	if c.kms != nil {
		payloadToStore, err = c.kms.Encrypt(ctx, plaintext, digest)
		if err != nil {
			return "", fmt.Errorf("kms encrypt cas snapshot: %w", err)
		}
	} else if c.cipher != nil {
		payloadToStore, err = c.cipher.Encrypt(plaintext, digest)
		if err != nil {
			return "", fmt.Errorf("encrypt cas snapshot: %w", err)
		}
	}

	// Write detached signature BEFORE the data blob so a transient signature write failure
	// never leaves an orphaned unsigned .json object that bricks subsequent retries.
	if c.signer != nil && c.signer.CanSign() {
		manifest, err := c.signer.SignHash("cas_snapshot", digest, time.Now().UTC())
		if err != nil {
			return "", fmt.Errorf("sign cas snapshot: %w", err)
		}
		sigBytes, err := json.Marshal(manifest)
		if err != nil {
			return "", err
		}
		if err := c.backend.PutObject(ctx, sigKey, sigBytes); err != nil {
			return "", fmt.Errorf("store cas signature %s: %w", sigKey, err)
		}
	}

	if err := c.backend.PutObject(ctx, objKey, payloadToStore); err != nil {
		return "", fmt.Errorf("store cas object %s: %w", objKey, err)
	}

	return uriPrefix + digest, nil
}

// GetSnapshot loads, decrypts (if encrypted), and cryptographically verifies a ContextSnapshot.
func (c *CAS) GetSnapshot(ref string) (schema.ContextSnapshot, error) {
	raw, _, err := c.GetRaw(ref)
	if err != nil {
		return schema.ContextSnapshot{}, err
	}
	var snap schema.ContextSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return schema.ContextSnapshot{}, fmt.Errorf("unmarshal cas snapshot %s: %w", ref, err)
	}
	return snap, nil
}

// GetRaw retrieves the verified plaintext canonical JSON bytes and full 64-char SHA-256 digest for ref.
func (c *CAS) GetRaw(ref string) ([]byte, string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	trimmed := strings.TrimSpace(ref)
	trimmed = strings.TrimPrefix(trimmed, casURIPrefix)
	trimmed = strings.TrimPrefix(trimmed, casEncURIPrefix)
	trimmed = strings.ToLower(trimmed)
	if !isValidHexDigest(trimmed) {
		return nil, "", fmt.Errorf("invalid cas reference %q: expected 8-64 hex characters", ref)
	}

	ctx := context.Background()
	objKey, sigKey, expectedDigest, err := c.resolveKeysLocked(ctx, trimmed)
	if err != nil {
		return nil, "", err
	}

	plaintext, err := c.readAndVerifyLocked(ctx, objKey, sigKey, expectedDigest)
	if err != nil {
		return nil, "", err
	}
	return plaintext, expectedDigest, nil
}

func (c *CAS) readAndVerifyLocked(ctx context.Context, objKey, sigKey, expectedDigest string) ([]byte, error) {
	plaintext, _, err := c.readAndVerifyWithMetaLocked(ctx, objKey, sigKey, expectedDigest)
	return plaintext, err
}

func (c *CAS) readAndVerifyWithMetaLocked(ctx context.Context, objKey, sigKey, expectedDigest string) ([]byte, bool, error) {
	storedBytes, err := c.backend.GetObject(ctx, objKey)
	if err != nil {
		if errors.Is(err, ErrCASNotFound) {
			return nil, false, fmt.Errorf("%w: %s", ErrCASNotFound, expectedDigest)
		}
		return nil, false, err
	}

	plaintext := storedBytes
	isEncrypted := false
	if crypto.IsKMSEnvelope(storedBytes) {
		isEncrypted = true
		if c.kms == nil {
			return nil, true, fmt.Errorf("%w: snapshot %s is KMS-encrypted; configure KMS provider", ErrTamperedCASBlob, expectedDigest)
		}
		plaintext, err = c.kms.Decrypt(ctx, storedBytes, expectedDigest)
		if err != nil {
			return nil, true, fmt.Errorf("%w: %w", ErrTamperedCASBlob, err)
		}
	} else if crypto.IsEncryptedEnvelope(storedBytes) {
		isEncrypted = true
		if c.cipher == nil {
			return nil, true, fmt.Errorf("%w: snapshot %s is AES-256-GCM encrypted; provide DFIR_ENCRYPTION_KEY", ErrTamperedCASBlob, expectedDigest)
		}
		plaintext, err = c.cipher.Decrypt(storedBytes, expectedDigest)
		if err != nil {
			return nil, true, fmt.Errorf("%w: %w", ErrTamperedCASBlob, err)
		}
	}

	actualSum := sha256.Sum256(plaintext)
	actualHex := hex.EncodeToString(actualSum[:])
	if actualHex != expectedDigest {
		return nil, isEncrypted, fmt.Errorf("%w: expected sha256 %s, got %s", ErrTamperedCASBlob, expectedDigest, actualHex)
	}

	// Verify detached Ed25519 signature manifest if present (or required by configured signer).
	hasSig, statErr := c.backend.StatObject(ctx, sigKey)
	if statErr != nil {
		return nil, isEncrypted, statErr
	}
	if hasSig {
		sigRaw, err := c.backend.GetObject(ctx, sigKey)
		if err != nil {
			return nil, isEncrypted, err
		}
		var manifest crypto.SignatureManifest
		if err := json.Unmarshal(sigRaw, &manifest); err != nil {
			return nil, isEncrypted, fmt.Errorf("%w: malformed signature manifest for %s", ErrTamperedCASBlob, expectedDigest)
		}
		trustedPub := ""
		if c.signer != nil {
			trustedPub = c.signer.PublicKeyHex()
		}
		if err := crypto.VerifyManifest(manifest, "cas_snapshot", expectedDigest, trustedPub); err != nil {
			return nil, isEncrypted, fmt.Errorf("%w: %w", ErrTamperedCASBlob, err)
		}
	} else if c.signer != nil {
		return nil, isEncrypted, fmt.Errorf("%w: missing required ed25519 signature for %s", ErrTamperedCASBlob, expectedDigest)
	}

	return plaintext, isEncrypted, nil
}

func (c *CAS) resolveKeysLocked(ctx context.Context, hexRef string) (string, string, string, error) {
	if len(hexRef) == 64 {
		objKey := fmt.Sprintf("sha256/%s/%s.json", hexRef[:2], hexRef)
		sigKey := fmt.Sprintf("sha256/%s/%s.sig", hexRef[:2], hexRef)
		exists, err := c.backend.StatObject(ctx, objKey)
		if err != nil {
			return "", "", "", err
		}
		if !exists {
			return "", "", "", fmt.Errorf("%w: %s", ErrCASNotFound, hexRef)
		}
		return objKey, sigKey, hexRef, nil
	}

	prefix := fmt.Sprintf("sha256/%s/%s", hexRef[:2], hexRef)
	keys, err := c.backend.ListKeys(ctx, prefix)
	if err != nil {
		return "", "", "", err
	}

	var matches []string
	for _, k := range keys {
		if strings.HasSuffix(k, ".json") {
			parts := strings.Split(k, "/")
			base := strings.TrimSuffix(parts[len(parts)-1], ".json")
			if strings.HasPrefix(base, hexRef) {
				matches = append(matches, base)
			}
		}
	}
	if len(matches) == 0 {
		return "", "", "", fmt.Errorf("%w: %s", ErrCASNotFound, hexRef)
	}
	if len(matches) > 1 {
		return "", "", "", fmt.Errorf("ambiguous cas prefix %q matched %d blobs", hexRef, len(matches))
	}
	digest := matches[0]
	return fmt.Sprintf("sha256/%s/%s.json", digest[:2], digest),
		fmt.Sprintf("sha256/%s/%s.sig", digest[:2], digest),
		digest, nil
}

// VerifyAll audits every CAS blob on the backing store, checking SHA-256 content hashes,
// AES-256-GCM authentication tags (when encrypted), and Ed25519 signature manifests.
func (c *CAS) VerifyAll() (int, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	ctx := context.Background()
	keys, err := c.backend.ListKeys(ctx, "sha256/")
	if err != nil {
		return 0, err
	}

	count := 0
	for _, k := range keys {
		if !strings.HasSuffix(k, ".json") {
			continue
		}
		parts := strings.Split(k, "/")
		digest := strings.TrimSuffix(parts[len(parts)-1], ".json")
		if len(parts) != 3 || parts[0] != "sha256" || len(digest) != 64 || !isValidHexDigest(digest) || parts[1] != digest[:2] {
			return count, fmt.Errorf("%w: invalid cas shard path %q", ErrTamperedCASBlob, k)
		}
		sigKey := strings.TrimSuffix(k, ".json") + ".sig"
		if _, err := c.readAndVerifyLocked(ctx, k, sigKey, digest); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func isValidHexDigest(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
