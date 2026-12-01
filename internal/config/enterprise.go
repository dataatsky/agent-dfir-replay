// Package config loads enterprise deployment configuration (S3 CAS, KMS/env key paths,
// pinned verification keys, corporate domain policies, and retention controls).
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/store"
)

// EnterpriseConfig defines a production deployment configuration for dfir-replay.
type EnterpriseConfig struct {
	StoreDir  string           `json:"store_dir"`
	S3        *S3BackendConfig `json:"s3,omitempty"`
	Custody   CustodyConfig    `json:"custody"`
	Policy    PolicyConfig     `json:"policy"`
	Retention RetentionConfig  `json:"retention"`
}

// S3BackendConfig configures S3/MinIO/R2 object storage for CAS snapshots.
// Credentials (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN) are always read from env/IAM.
type S3BackendConfig struct {
	Endpoint string `json:"endpoint"`
	Region   string `json:"region"`
	Bucket   string `json:"bucket"`
	Prefix   string `json:"prefix,omitempty"`
}

// CustodyConfig configures encryption, out-of-band signing keys, and W3C tracestate HMAC authentication.
type CustodyConfig struct {
	EncryptionKeyFile       string `json:"encryption_key_file,omitempty"`
	SigningKeyEnvVar        string `json:"signing_key_env_var,omitempty"`        // defaults to DFIR_SIGNING_PRIVATE_KEY
	PinnedPublicKeyFile     string `json:"pinned_public_key_file,omitempty"`     // out-of-band public key for verify
	TraceStateHMACSecretEnv string `json:"tracestate_hmac_secret_env,omitempty"` // defaults to DFIR_TRACESTATE_SECRET
	RequireEncryptedCAS     bool   `json:"require_encrypted_cas,omitempty"`
}

// PolicyConfig customizes enterprise internal email domains and internal host suffixes
// used by default egress classifiers during replay and ablation.
type PolicyConfig struct {
	InternalEmailDomains []string `json:"internal_email_domains,omitempty"`
	InternalHostSuffixes []string `json:"internal_host_suffixes,omitempty"`
}

// RetentionConfig documents forensic evidence retention SLAs.
type RetentionConfig struct {
	CASTTLDays         int  `json:"cas_ttl_days,omitempty"`
	WALRetentionDays   int  `json:"wal_retention_days,omitempty"`
	RequireSignedSpans bool `json:"require_signed_spans,omitempty"`
}

// Load reads and parses an EnterpriseConfig JSON file from path.
// Unknown JSON fields and partial S3 configurations fail closed.
func Load(path string) (*EnterpriseConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read enterprise config %s: %w", path, err)
	}
	var cfg EnterpriseConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse enterprise config %s: %w", path, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("parse enterprise config %s: unexpected trailing data", path)
	}
	if cfg.S3 != nil {
		if strings.TrimSpace(cfg.S3.Endpoint) == "" || strings.TrimSpace(cfg.S3.Bucket) == "" {
			return nil, fmt.Errorf("enterprise config %s: partial s3 config (both s3.endpoint and s3.bucket are required)", path)
		}
	}
	if cfg.StoreDir == "" {
		cfg.StoreDir = ".forensic"
	}
	return &cfg, nil
}

// TraceStateHMACSecret resolves the W3C tracestate HMAC secret using Custody.TraceStateHMACSecretEnv
// (falling back to DFIR_TRACESTATE_SECRET).
func (c *EnterpriseConfig) TraceStateHMACSecret() string {
	if c != nil && strings.TrimSpace(c.Custody.TraceStateHMACSecretEnv) != "" {
		if v := os.Getenv(strings.TrimSpace(c.Custody.TraceStateHMACSecretEnv)); v != "" {
			return v
		}
	}
	return os.Getenv("DFIR_TRACESTATE_SECRET")
}

// ToStoreOptions translates EnterpriseConfig into store.StoreOptions, reading key files safely
// and failing closed on policy violations or partial S3 configuration.
func (c *EnterpriseConfig) ToStoreOptions() (store.StoreOptions, error) {
	opts := store.StoreOptions{}

	if c.Custody.EncryptionKeyFile != "" {
		b, err := os.ReadFile(c.Custody.EncryptionKeyFile)
		if err != nil {
			return store.StoreOptions{}, fmt.Errorf("read custody.encryption_key_file: %w", err)
		}
		opts.EncryptionKey = strings.TrimSpace(string(b))
	}
	if c.Custody.RequireEncryptedCAS && opts.EncryptionKey == "" && os.Getenv("DFIR_ENCRYPTION_KEY") == "" && os.Getenv("DFIR_KMS_PROVIDER") == "" {
		return store.StoreOptions{}, fmt.Errorf("enterprise policy requires encrypted CAS (set DFIR_ENCRYPTION_KEY, DFIR_KMS_PROVIDER, or custody.encryption_key_file)")
	}

	if c.Custody.PinnedPublicKeyFile != "" {
		b, err := os.ReadFile(c.Custody.PinnedPublicKeyFile)
		if err != nil {
			return store.StoreOptions{}, fmt.Errorf("read custody.pinned_public_key_file: %w", err)
		}
		opts.PublicKeyHex = strings.TrimSpace(string(b))
	}

	if envName := strings.TrimSpace(c.Custody.SigningKeyEnvVar); envName != "" {
		if privHex := strings.TrimSpace(os.Getenv(envName)); privHex != "" {
			signer, err := crypto.LoadSignerFromPrivateHex(privHex)
			if err != nil {
				return store.StoreOptions{}, fmt.Errorf("load signing key from %s: %w", envName, err)
			}
			opts.Signer = signer
		}
	}
	if opts.Signer != nil && opts.PublicKeyHex != "" && !strings.EqualFold(opts.Signer.PublicKeyHex(), opts.PublicKeyHex) {
		return store.StoreOptions{}, fmt.Errorf("custody key mismatch: signing key public hex does not match custody.pinned_public_key_file")
	}

	if c.S3 != nil {
		if strings.TrimSpace(c.S3.Endpoint) == "" || strings.TrimSpace(c.S3.Bucket) == "" {
			return store.StoreOptions{}, fmt.Errorf("partial s3 config: both s3.endpoint and s3.bucket are required")
		}
		opts.S3 = &store.S3Config{
			Endpoint:        c.S3.Endpoint,
			Region:          c.S3.Region,
			Bucket:          c.S3.Bucket,
			Prefix:          c.S3.Prefix,
			AccessKeyID:     os.Getenv("AWS_ACCESS_KEY_ID"),
			SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
			SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
		}
	}

	return opts, nil
}
