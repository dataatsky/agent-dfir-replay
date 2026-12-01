package tests

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
)

// TestMinIO_Contract_S3CAS_MultiTenantAndEncryption verifies our zero-dependency AWS SigV4
// S3 backend against a real MinIO server (activated in CI via DFIR_TEST_MINIO_ENDPOINT).
func TestMinIO_Contract_S3CAS_MultiTenantAndEncryption(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("DFIR_TEST_MINIO_ENDPOINT"))
	if endpoint == "" {
		t.Skip("DFIR_TEST_MINIO_ENDPOINT not set; skipping live MinIO S3 contract test")
	}
	bucket := os.Getenv("DFIR_TEST_MINIO_BUCKET")
	if bucket == "" {
		bucket = "dfir-ci-bucket"
	}
	accessKey := os.Getenv("DFIR_TEST_MINIO_ACCESS_KEY")
	if accessKey == "" {
		accessKey = "dfiradmin"
	}
	secretKey := os.Getenv("DFIR_TEST_MINIO_SECRET_KEY")
	if secretKey == "" {
		secretKey = "dfirsecretpass"
	}

	keyA, err := crypto.GenerateSymmetricKeyHex()
	if err != nil {
		t.Fatalf("generate keyA: %v", err)
	}
	keyB, err := crypto.GenerateSymmetricKeyHex()
	if err != nil {
		t.Fatalf("generate keyB: %v", err)
	}

	storeA, err := store.OpenWithOptions(filepath.Join(t.TempDir(), "tenant-a"), store.StoreOptions{
		EncryptionKey: keyA,
		S3: &store.S3Config{
			Endpoint:        endpoint,
			Region:          "us-east-1",
			Bucket:          bucket,
			Prefix:          "tenants/tenant-a/cas",
			AccessKeyID:     accessKey,
			SecretAccessKey: secretKey,
		},
	})
	if err != nil {
		t.Fatalf("open tenant-a S3 store: %v", err)
	}

	storeB, err := store.OpenWithOptions(filepath.Join(t.TempDir(), "tenant-b"), store.StoreOptions{
		EncryptionKey: keyB,
		S3: &store.S3Config{
			Endpoint:        endpoint,
			Region:          "us-east-1",
			Bucket:          bucket,
			Prefix:          "tenants/tenant-b/cas",
			AccessKeyID:     accessKey,
			SecretAccessKey: secretKey,
		},
	})
	if err != nil {
		t.Fatalf("open tenant-b S3 store: %v", err)
	}

	// Put 3 encrypted + Ed25519-signed snapshots under Tenant A
	var refs []string
	for i := 1; i <= 3; i++ {
		snap := schema.ContextSnapshot{
			SchemaVersion:  "dfir.cas.v1",
			SystemProvider: "openai",
			Model:          "gpt-4o",
			SystemPrompt:   fmt.Sprintf("Tenant A confidential prompt #%d", i),
			Messages:       []schema.ChatMessage{{Role: "user", Content: fmt.Sprintf("Ticket #%d", i)}},
		}
		ref, err := storeA.CAS.PutSnapshot(snap)
		if err != nil {
			t.Fatalf("tenant-a PutSnapshot #%d failed: %v", i, err)
		}
		if !strings.HasPrefix(ref, "cas+enc://sha256/") {
			t.Fatalf("expected cas+enc:// URI, got %s", ref)
		}
		refs = append(refs, ref)
	}

	// Verify Tenant A decrypts & authenticates every snapshot on live MinIO
	for i, ref := range refs {
		got, err := storeA.CAS.GetSnapshot(ref)
		if err != nil {
			t.Fatalf("tenant-a GetSnapshot(%s) failed: %v", ref, err)
		}
		wantPrompt := fmt.Sprintf("Tenant A confidential prompt #%d", i+1)
		if got.SystemPrompt != wantPrompt {
			t.Fatalf("prompt mismatch: got %q want %q", got.SystemPrompt, wantPrompt)
		}
	}

	// Verify ListObjects + full Ed25519 + AES-256-GCM custody audit on Tenant A
	verifiedA, err := storeA.CAS.VerifyAll()
	if err != nil || verifiedA < 3 {
		t.Fatalf("tenant-a VerifyAll failed: count=%d err=%v", verifiedA, err)
	}

	// Multi-tenant isolation check: Tenant B must NOT see or decrypt Tenant A's snapshots
	if _, err := storeB.CAS.GetSnapshot(refs[0]); err == nil {
		t.Fatalf("multi-tenant isolation violation: tenant-b was able to read tenant-a snapshot %s", refs[0])
	}
	verifiedB, err := storeB.CAS.VerifyAll()
	if err != nil || verifiedB != 0 {
		t.Fatalf("expected tenant-b to have 0 snapshots, got count=%d err=%v", verifiedB, err)
	}
}
