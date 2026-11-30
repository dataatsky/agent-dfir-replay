package store

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/sqlite"
)

// StoreOptions configures cryptographic chain-of-custody and storage backends for ForensicStore.
type StoreOptions struct {
	EncryptionKey string // 64-char hex or base64 32-byte AES-256-GCM master key (falls back to DFIR_ENCRYPTION_KEY)
	PublicKeyHex  string // Optional out-of-band pinned Ed25519 public key hex for verification-only mode
	DisableSign   bool   // Disable automatic Ed25519 collector keypair signing
	Signer        *crypto.Signer
	KMSProvider   crypto.KMSProvider // Optional Vault/AWS/GCP KMS provider for hardware-backed DEK wrapping
	S3            *S3Config          // Optional S3-compatible backend for CAS (falls back to DFIR_S3_ENDPOINT + DFIR_S3_BUCKET)
}

// ForensicStore bundles the SQLite database, Span Store, Memory WAL, CAS, and cryptographic custody keys.
type ForensicStore struct {
	RootDir string
	DB      *sqlite.DB
	CAS     *CAS
	Traces  *TraceDB
	WAL     *MemoryWAL
	Signer  *crypto.Signer
	Cipher  *crypto.EnvelopeCipher
	KMS     *crypto.KMSEnvelopeCipher
}

// Open opens or initializes a ForensicStore at rootDir with automatic Ed25519 chain-of-custody signing
// and environment-aware AES-256-GCM / S3 configuration.
func Open(rootDir string) (*ForensicStore, error) {
	return OpenWithOptions(rootDir, StoreOptions{})
}

// OpenWithOptions opens or initializes a ForensicStore at rootDir with explicit StoreOptions.
func OpenWithOptions(rootDir string, opts StoreOptions) (*ForensicStore, error) {
	if err := os.MkdirAll(rootDir, 0o750); err != nil {
		return nil, fmt.Errorf("create forensic store root %s: %w", rootDir, err)
	}

	dbPath := filepath.Join(rootDir, "forensic.db")
	db, err := sqlite.Open(dbPath)
	if err != nil {
		return nil, err
	}

	var signer *crypto.Signer
	if !opts.DisableSign {
		switch {
		case opts.Signer != nil:
			signer = opts.Signer
		case opts.PublicKeyHex != "":
			signer, err = crypto.NewVerifierOnly(opts.PublicKeyHex)
			if err != nil {
				return nil, fmt.Errorf("parse pinned ed25519 public key: %w", err)
			}
		case os.Getenv("DFIR_SIGNING_PRIVATE_KEY") != "":
			signer, err = crypto.LoadSignerFromPrivateHex(os.Getenv("DFIR_SIGNING_PRIVATE_KEY"))
			if err != nil {
				return nil, fmt.Errorf("load DFIR_SIGNING_PRIVATE_KEY: %w", err)
			}
		default:
			signer, err = crypto.LoadOrCreateSigner(filepath.Join(rootDir, "keys"))
			if err != nil {
				return nil, fmt.Errorf("load/create ed25519 custody signer: %w", err)
			}
		}
	}

	encKeyStr := opts.EncryptionKey
	if encKeyStr == "" {
		encKeyStr = os.Getenv("DFIR_ENCRYPTION_KEY")
	}
	var envCipher *crypto.EnvelopeCipher
	if encKeyStr != "" {
		rawKey, err := crypto.ParseSymmetricKey(encKeyStr)
		if err != nil {
			return nil, err
		}
		envCipher, err = crypto.NewEnvelopeCipher(rawKey)
		if err != nil {
			return nil, err
		}
	}

	var objBackend ObjectBackend
	s3Cfg := opts.S3
	if s3Cfg == nil && os.Getenv("DFIR_S3_ENDPOINT") != "" && os.Getenv("DFIR_S3_BUCKET") != "" {
		s3Cfg = &S3Config{
			Endpoint:        os.Getenv("DFIR_S3_ENDPOINT"),
			Region:          os.Getenv("DFIR_S3_REGION"),
			Bucket:          os.Getenv("DFIR_S3_BUCKET"),
			Prefix:          os.Getenv("DFIR_S3_PREFIX"),
			AccessKeyID:     os.Getenv("AWS_ACCESS_KEY_ID"),
			SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
			SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
		}
	}
	if s3Cfg != nil {
		objBackend, err = NewS3HTTPBackend(*s3Cfg)
		if err != nil {
			return nil, err
		}
	} else {
		objBackend, err = NewFSObjectBackend(filepath.Join(rootDir, "cas"))
		if err != nil {
			return nil, err
		}
	}

	var kmsCipher *crypto.KMSEnvelopeCipher
	kmsProv := opts.KMSProvider
	if kmsProv == nil {
		kmsProv = kmsProviderFromEnv()
	}
	if kmsProv != nil {
		kmsCipher, err = crypto.NewKMSEnvelopeCipher(kmsProv)
		if err != nil {
			return nil, fmt.Errorf("init kms envelope cipher: %w", err)
		}
	}

	cas, err := NewCASWithOptions(CASOptions{
		Backend: objBackend,
		Cipher:  envCipher,
		KMS:     kmsCipher,
		Signer:  signer,
	})
	if err != nil {
		return nil, err
	}

	traces, err := NewTraceDBWithSigner(db, signer)
	if err != nil {
		return nil, err
	}

	wal, err := NewMemoryWALWithSigner(db, signer)
	if err != nil {
		return nil, err
	}

	return &ForensicStore{
		RootDir: rootDir,
		DB:      db,
		CAS:     cas,
		Traces:  traces,
		WAL:     wal,
		Signer:  signer,
		Cipher:  envCipher,
		KMS:     kmsCipher,
	}, nil
}

func kmsProviderFromEnv() crypto.KMSProvider {
	switch os.Getenv("DFIR_KMS_PROVIDER") {
	case "vault", "vault-transit":
		if os.Getenv("VAULT_ADDR") != "" && os.Getenv("DFIR_KMS_KEY_ID") != "" {
			return crypto.NewVaultTransitKMSProvider(
				os.Getenv("VAULT_ADDR"),
				os.Getenv("VAULT_TOKEN"),
				os.Getenv("DFIR_VAULT_MOUNT"),
				os.Getenv("DFIR_KMS_KEY_ID"),
				os.Getenv("VAULT_NAMESPACE"),
			)
		}
	case "aws", "aws-kms":
		if os.Getenv("DFIR_KMS_KEY_ID") != "" {
			return crypto.NewAWSKMSProvider(
				os.Getenv("DFIR_KMS_KEY_ID"),
				os.Getenv("AWS_REGION"),
				os.Getenv("DFIR_KMS_ENDPOINT"),
				os.Getenv("AWS_ACCESS_KEY_ID"),
				os.Getenv("AWS_SECRET_ACCESS_KEY"),
				os.Getenv("AWS_SESSION_TOKEN"),
			)
		}
	case "gcp", "gcp-kms":
		if os.Getenv("DFIR_KMS_KEY_ID") != "" && os.Getenv("DFIR_GCP_ACCESS_TOKEN") != "" {
			return crypto.NewGCPCloudKMSProvider(
				os.Getenv("DFIR_KMS_KEY_ID"),
				os.Getenv("DFIR_KMS_ENDPOINT"),
				os.Getenv("DFIR_GCP_ACCESS_TOKEN"),
			)
		}
	}
	return nil
}
