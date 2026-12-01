package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/agent-dfir/dfir-replay/internal/awsauth"
	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/sqlite"
	"github.com/agent-dfir/dfir-replay/internal/store"
)

// HIGH #3: Invalid AES-GCM nonce lengths must return ErrDecryptionFailed and never panic.
func TestAudit_AESGCMInvalidNonceLengthNoPanic(t *testing.T) {
	keyHex, err := crypto.GenerateSymmetricKeyHex()
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := crypto.ParseSymmetricKey(keyHex)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := crypto.NewEnvelopeCipher(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	validEnvBytes, err := ec.Encrypt([]byte(`{"hello":"world"}`), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}

	var env crypto.EncryptedEnvelope
	if err := json.Unmarshal(validEnvBytes, &env); err != nil {
		t.Fatal(err)
	}

	// Short dekNonce
	badDEKNonce := env
	badDEKNonce.WrappedDEKNonce = base64.StdEncoding.EncodeToString([]byte("short"))
	b, _ := json.Marshal(badDEKNonce)
	if _, err := ec.Decrypt(b, env.PlaintextSHA256); !errors.Is(err, crypto.ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for short dekNonce, got %v", err)
	}

	// Short dataNonce
	badDataNonce := env
	badDataNonce.DataNonce = base64.StdEncoding.EncodeToString([]byte("1234"))
	b, _ = json.Marshal(badDataNonce)
	if _, err := ec.Decrypt(b, env.PlaintextSHA256); !errors.Is(err, crypto.ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for short dataNonce, got %v", err)
	}

	// KMS envelope with invalid dataNonce length
	mockKMS := &staticDEKKMSProvider{dek: make([]byte, 32)}
	if _, err := io.ReadFull(rand.Reader, mockKMS.dek); err != nil {
		t.Fatal(err)
	}
	kc, err := crypto.NewKMSEnvelopeCipher(mockKMS)
	if err != nil {
		t.Fatal(err)
	}
	kmsEnvBytes, err := kc.Encrypt(context.Background(), []byte(`{"k":"v"}`), env.PlaintextSHA256)
	if err != nil {
		t.Fatal(err)
	}
	var kmsEnv crypto.EncryptedEnvelope
	if err := json.Unmarshal(kmsEnvBytes, &kmsEnv); err != nil {
		t.Fatal(err)
	}
	kmsEnv.DataNonce = base64.StdEncoding.EncodeToString([]byte("bad"))
	b, _ = json.Marshal(kmsEnv)
	if _, err := kc.Decrypt(context.Background(), b, env.PlaintextSHA256); !errors.Is(err, crypto.ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for invalid kms dataNonce, got %v", err)
	}
}

type staticDEKKMSProvider struct {
	dek []byte
}

func (m *staticDEKKMSProvider) ProviderName() string { return "mock-kms" }
func (m *staticDEKKMSProvider) KeyID() string        { return "key-1" }
func (m *staticDEKKMSProvider) WrapDEK(_ context.Context, dek []byte, _ string) (string, error) {
	m.dek = append([]byte(nil), dek...)
	return base64.StdEncoding.EncodeToString(dek), nil
}
func (m *staticDEKKMSProvider) UnwrapDEK(_ context.Context, _ string, _ string) ([]byte, error) {
	return append([]byte(nil), m.dek...), nil
}

// HIGH #4: TraceDB LIKE wildcard escaping & ambiguous multi-trace prefix rejection.
func TestAudit_TraceDBLikeInjectionAndAmbiguity(t *testing.T) {
	fs, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	spans := []schema.Span{
		{TraceID: "abcdef120000001a", SpanID: "11111111aaaaaaaa", Name: "s1", StartTime: now, EndTime: now, Status: "OK"},
		{TraceID: "abcdef120000002b", SpanID: "22222222bbbbbbbb", Name: "s2", StartTime: now, EndTime: now, Status: "OK"},
	}
	if _, err := fs.Traces.RecordSpans(spans); err != nil {
		t.Fatal(err)
	}

	// Wildcard injection must return 0 spans, not dump the table.
	got, err := fs.Traces.GetTraceSpans("%%%%%%%%")
	if err != nil {
		t.Fatalf("unexpected error on wildcard trace query: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("LIKE wildcard injection leaked %d spans", len(got))
	}
	if _, err := fs.Traces.GetSpan("________"); !errors.Is(err, store.ErrSpanNotFound) {
		t.Fatalf("expected ErrSpanNotFound for underscore wildcard, got %v", err)
	}

	// Ambiguous trace prefix matching 2 distinct traces must return an error.
	if _, err := fs.Traces.GetTraceSpans("abcdef12"); err == nil {
		t.Fatalf("expected error for ambiguous trace_id prefix matching multiple traces")
	}

	// Unambiguous prefix succeeds.
	got, err = fs.Traces.GetTraceSpans("abcdef120000001")
	if err != nil || len(got) != 1 || got[0].SpanID != "11111111aaaaaaaa" {
		t.Fatalf("expected 1 span for unambiguous prefix, got len=%d err=%v", len(got), err)
	}
}

// HIGH #5: Length-prefixed hashes prevent '|' delimiter smuggling across fields.
func TestAudit_DelimiterSmugglingPrevented(t *testing.T) {
	fs, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	// Two WAL records that would collide under naive '|' concatenation:
	// ("a|b", "c") vs ("a", "b|c") in Principal / SourceURI.
	r1, err := fs.WAL.Append(store.WALAppendInput{
		MemoryID:      "mem_smuggle_1",
		Operation:     schema.WALInsert,
		Timestamp:     now,
		OriginTraceID: "tr1",
		OriginSpanID:  "sp1",
		Principal:     "a|b",
		SourceURI:     "c",
		TrustLevel:    schema.TrustUntrustedExternal,
		Content:       "payload",
	})
	if err != nil {
		t.Fatal(err)
	}

	fs2, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r2, err := fs2.WAL.Append(store.WALAppendInput{
		MemoryID:      "mem_smuggle_1",
		Operation:     schema.WALInsert,
		Timestamp:     now,
		OriginTraceID: "tr1",
		OriginSpanID:  "sp1",
		Principal:     "a",
		SourceURI:     "b|c",
		TrustLevel:    schema.TrustUntrustedExternal,
		Content:       "payload",
	})
	if err != nil {
		t.Fatal(err)
	}
	if r1.WALHash == r2.WALHash {
		t.Fatalf("WAL hash collision via '|' delimiter smuggling: %s", r1.WALHash)
	}
}

// HIGH #6: KMS and S3 environment configuration must fail closed on invalid/partial values.
func TestAudit_FailClosedKMSS3EnvConfig(t *testing.T) {
	t.Run("unknown_kms_provider", func(t *testing.T) {
		t.Setenv("DFIR_KMS_PROVIDER", "unknown-hsm")
		if _, err := store.Open(t.TempDir()); err == nil {
			t.Fatalf("expected error on unknown DFIR_KMS_PROVIDER")
		}
	})
	t.Run("incomplete_vault_kms", func(t *testing.T) {
		t.Setenv("DFIR_KMS_PROVIDER", "vault")
		t.Setenv("VAULT_ADDR", "")
		t.Setenv("DFIR_KMS_KEY_ID", "")
		if _, err := store.Open(t.TempDir()); err == nil {
			t.Fatalf("expected error on incomplete vault KMS config")
		}
	})
	t.Run("incomplete_gcp_kms", func(t *testing.T) {
		t.Setenv("DFIR_KMS_PROVIDER", "gcp")
		t.Setenv("DFIR_KMS_KEY_ID", "projects/p/locations/l/keyRings/r/cryptoKeys/k")
		t.Setenv("DFIR_GCP_ACCESS_TOKEN", "")
		if _, err := store.Open(t.TempDir()); err == nil {
			t.Fatalf("expected error on incomplete gcp KMS config")
		}
	})
	t.Run("partial_s3_config", func(t *testing.T) {
		t.Setenv("DFIR_KMS_PROVIDER", "")
		t.Setenv("DFIR_S3_ENDPOINT", "https://s3.us-east-1.amazonaws.com")
		t.Setenv("DFIR_S3_BUCKET", "")
		if _, err := store.Open(t.TempDir()); err == nil {
			t.Fatalf("expected error on partial S3 env config (endpoint without bucket)")
		}
	})
}

// HIGH #7 & #8: Trigger integrity verification, content_preview & prev_content_sha256 checks, and TOCTOU-free VerifyChainWithHead.
func TestAudit_TriggersPreviewPrevSHAAndVerifyChainWithHead(t *testing.T) {
	dir := t.TempDir()
	fs, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := fs.Traces.RecordSpan(schema.Span{
		TraceID: "tr_trig_1", SpanID: "sp_trig_1", Name: "op", StartTime: now, EndTime: now, Status: "OK",
	}); err != nil {
		t.Fatal(err)
	}
	rec1, err := fs.WAL.Append(store.WALAppendInput{
		MemoryID: "mem_1", Operation: schema.WALInsert, Timestamp: now,
		OriginTraceID: "tr_trig_1", OriginSpanID: "sp_trig_1", SourceURI: "src://1",
		TrustLevel: schema.TrustInternalTrusted, Content: "initial content",
	})
	if err != nil {
		t.Fatal(err)
	}
	rec2, err := fs.WAL.Append(store.WALAppendInput{
		MemoryID: "mem_1", Operation: schema.WALUpdate, Timestamp: now.Add(time.Second),
		OriginTraceID: "tr_trig_1", OriginSpanID: "sp_trig_1", SourceURI: "src://2",
		TrustLevel: schema.TrustInternalTrusted, Content: "updated content",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec2.PrevContentSHA256 != rec1.ContentSHA256 {
		t.Fatalf("expected prev_content_sha256 linkage")
	}

	// VerifyChainWithHead under concurrent appends must not race.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 3; i++ {
			_, _ = fs.WAL.Append(store.WALAppendInput{
				MemoryID: "mem_conc", Operation: schema.WALInsert,
				OriginTraceID: "tr_c", OriginSpanID: "sp_c", SourceURI: "src://c",
				TrustLevel: schema.TrustInternalTrusted, Content: "concurrent",
			})
		}
	}()
	if _, err := fs.WAL.VerifyChainWithHead(1, ""); err != nil {
		t.Fatalf("VerifyChainWithHead failed: %v", err)
	}
	wg.Wait()

	// Dropping otel_spans trigger must fail VerifySpans().
	if err := fs.DB.Exec(`DROP TRIGGER trg_otel_spans_no_delete;`); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Traces.VerifySpans(); !errors.Is(err, store.ErrTamperedSpan) {
		t.Fatalf("expected ErrTamperedSpan when otel_spans trigger is dropped, got %v", err)
	}

	// Dropping memory_wal trigger must fail VerifyChain().
	if err := fs.DB.Exec(`DROP TRIGGER trg_memory_wal_no_update;`); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.WAL.VerifyChain(); !errors.Is(err, store.ErrTamperedWALChain) {
		t.Fatalf("expected ErrTamperedWALChain when memory_wal trigger is dropped, got %v", err)
	}

	// Tamper content_preview while restoring triggers -> VerifyChain must still catch it!
	if err := fs.DB.Exec(`UPDATE memory_wal SET content_preview = 'forged preview' WHERE seq_id = 1;`); err != nil {
		t.Fatal(err)
	}
	if err := fs.DB.Exec(`
		CREATE TRIGGER trg_memory_wal_no_update BEFORE UPDATE ON memory_wal
		BEGIN SELECT RAISE(ABORT, 'forensic violation'); END;
	`); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.WAL.VerifyChain(); !errors.Is(err, store.ErrTamperedWALChain) {
		t.Fatalf("expected ErrTamperedWALChain on tampered content_preview, got %v", err)
	}
}

// HIGH #9: CAS.PutSnapshot dual-write ordering, accurate dedup URI, and StatObject error propagation.
type faultInjectBackend struct {
	mu          sync.Mutex
	objects     map[string][]byte
	failSigOnce bool
	failStat    bool
}

func (b *faultInjectBackend) PutObject(_ context.Context, key string, data []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failSigOnce && strings.HasSuffix(key, ".sig") {
		b.failSigOnce = false
		return errors.New("simulated transient .sig write failure")
	}
	b.objects[key] = append([]byte(nil), data...)
	return nil
}
func (b *faultInjectBackend) GetObject(_ context.Context, key string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	d, ok := b.objects[key]
	if !ok {
		return nil, store.ErrCASNotFound
	}
	return append([]byte(nil), d...), nil
}
func (b *faultInjectBackend) StatObject(_ context.Context, key string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failStat {
		return false, errors.New("simulated stat outage")
	}
	_, ok := b.objects[key]
	return ok, nil
}
func (b *faultInjectBackend) ListKeys(_ context.Context, prefix string) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var keys []string
	for k := range b.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

func TestAudit_CASDualWriteOrderingDedupURIAndStatError(t *testing.T) {
	signer, err := crypto.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	backend := &faultInjectBackend{
		objects:     make(map[string][]byte),
		failSigOnce: true,
	}
	cas, err := store.NewCASWithOptions(store.CASOptions{
		Backend: backend,
		Signer:  signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap := schema.ContextSnapshot{
		CapturedAt:     time.Now().UTC(),
		SystemProvider: "test",
		Model:          "m1",
		SystemPrompt:   "hello",
	}

	// First attempt fails on .sig write; must NOT leave an orphaned .json object.
	if _, err := cas.PutSnapshot(snap); err == nil {
		t.Fatalf("expected first PutSnapshot to fail on .sig write")
	}
	if len(backend.objects) != 0 {
		t.Fatalf("expected no orphaned .json object after .sig write failure, got %v", backend.objects)
	}

	// Retry succeeds cleanly and returns cas:// (plaintext).
	uri1, err := cas.PutSnapshot(snap)
	if err != nil {
		t.Fatalf("retry PutSnapshot failed: %v", err)
	}
	if !strings.HasPrefix(uri1, "cas://sha256/") {
		t.Fatalf("expected cas:// URI for plaintext blob, got %s", uri1)
	}

	// Now enable encryption on a new CAS instance over the same backend:
	// dedup of the existing plaintext blob must STILL report cas:// (not cas+enc://).
	keyHex, _ := crypto.GenerateSymmetricKeyHex()
	rawKey, _ := crypto.ParseSymmetricKey(keyHex)
	ec, _ := crypto.NewEnvelopeCipher(rawKey)
	casEnc, err := store.NewCASWithOptions(store.CASOptions{
		Backend: backend,
		Cipher:  ec,
		Signer:  signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	uri2, err := casEnc.PutSnapshot(snap)
	if err != nil {
		t.Fatalf("dedup PutSnapshot with encryption enabled failed: %v", err)
	}
	if !strings.HasPrefix(uri2, "cas://sha256/") {
		t.Fatalf("expected accurate cas:// URI on dedup of plaintext blob, got %s", uri2)
	}

	// StatObject error must be propagated rather than swallowed.
	backend.failStat = true
	if _, err := casEnc.PutSnapshot(snap); err == nil || !strings.Contains(err.Error(), "simulated stat outage") {
		t.Fatalf("expected StatObject error to propagate, got %v", err)
	}
}

// HIGH #10: GCP empty ciphertext rejected & KMSEnvelopeCipher enforces 32-byte DEK.
type cryptoStoreRoundTripFunc func(*http.Request) (*http.Response, error)

func (f cryptoStoreRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type cryptoStoreErrReader struct{}

func (cryptoStoreErrReader) Read([]byte) (int, error) { return 0, errors.New("stream reset") }
func (cryptoStoreErrReader) Close() error             { return nil }

func TestAudit_KMSHardeningGCPAndDEKLength(t *testing.T) {
	// GCP empty ciphertext rejected.
	gcp := crypto.NewGCPCloudKMSProvider("projects/p/locations/l/keyRings/r/cryptoKeys/k", "https://kms.example/v1", "tok")
	gcp.Client = &http.Client{Transport: cryptoStoreRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(strings.NewReader(`{"ciphertext":""}`)),
			Header:     make(http.Header),
		}, nil
	})}
	if _, err := gcp.WrapDEK(context.Background(), make([]byte, 32), "aad"); err == nil {
		t.Fatalf("expected GCP WrapDEK to reject empty ciphertext")
	}

	// io.ReadAll error propagation in KMS.
	gcp.Client = &http.Client{Transport: cryptoStoreRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: cryptoStoreErrReader{}, Header: make(http.Header)}, nil
	})}
	if _, err := gcp.WrapDEK(context.Background(), make([]byte, 32), "aad"); err == nil || !strings.Contains(err.Error(), "stream reset") {
		t.Fatalf("expected io.ReadAll error propagation, got %v", err)
	}

	// KMSEnvelopeCipher enforces 32-byte DEK on UnwrapDEK (rejects 16-byte AES-128 key).
	shortDEKProvider := &staticDEKKMSProvider{dek: make([]byte, 16)}
	kc, err := crypto.NewKMSEnvelopeCipher(shortDEKProvider)
	if err != nil {
		t.Fatal(err)
	}
	envJSON, _ := json.Marshal(crypto.EncryptedEnvelope{
		Schema:          "dfir.cas.kms.v1",
		PlaintextSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		WrappedDEK:      "wrapped",
		DataNonce:       base64.StdEncoding.EncodeToString(make([]byte, 12)),
		Ciphertext:      base64.StdEncoding.EncodeToString([]byte("ciphertext1234567890")),
	})
	if _, err := kc.Decrypt(context.Background(), envJSON, ""); !errors.Is(err, crypto.ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for 16-byte unwrapped DEK, got %v", err)
	}
}

// HIGH #22: AWS SigV4 RFC 3986 URI & query canonicalization (%20 not +, reserved chars escaped, KMS custom path).
func TestAudit_AWSSigV4RFC3986Canonicalization(t *testing.T) {
	// Spaces must encode as %20, not +, and reserved chars like ':' and '@' must be escaped.
	q := url.Values{}
	q.Set("prefix", "tenant a/key:1@prod+2")
	q.Set("list-type", "2")
	cq := awsauth.CanonicalQueryString(q)
	if strings.Contains(cq, "+") {
		t.Fatalf("CanonicalQueryString must not contain '+', got %s", cq)
	}
	if !strings.Contains(cq, "prefix=tenant%20a%2Fkey%3A1%40prod%2B2") {
		t.Fatalf("unexpected RFC 3986 query canonicalization: %s", cq)
	}

	ep := awsauth.EncodePath("/bucket/a b/c:d@e+f")
	if ep != "/bucket/a%20b/c%3Ad%40e%2Bf" {
		t.Fatalf("unexpected EncodePath output: %s", ep)
	}

	// Verify AWS KMS signing uses actual request path (not hardcoded "/").
	var capturedAuthCustom, capturedAuthRoot string
	awsCustom := crypto.NewAWSKMSProvider("arn:aws:kms:us-east-1:123:key/abc", "us-east-1", "https://proxy.corp/kms-prefix", "AKIA", "SECRET", "")
	awsCustom.Client = &http.Client{Transport: cryptoStoreRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		capturedAuthCustom = req.Header.Get("Authorization")
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"CiphertextBlob":"Y2lwaGVy"}`)), Header: make(http.Header)}, nil
	})}
	if _, err := awsCustom.WrapDEK(context.Background(), make([]byte, 32), "aad"); err != nil {
		t.Fatal(err)
	}
	awsRoot := crypto.NewAWSKMSProvider("arn:aws:kms:us-east-1:123:key/abc", "us-east-1", "https://proxy.corp", "AKIA", "SECRET", "")
	awsRoot.Client = &http.Client{Transport: cryptoStoreRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		capturedAuthRoot = req.Header.Get("Authorization")
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"CiphertextBlob":"Y2lwaGVy"}`)), Header: make(http.Header)}, nil
	})}
	if _, err := awsRoot.WrapDEK(context.Background(), make([]byte, 32), "aad"); err != nil {
		t.Fatal(err)
	}
	if capturedAuthCustom == "" || capturedAuthRoot == "" || capturedAuthCustom == capturedAuthRoot {
		t.Fatalf("expected different SigV4 signatures for custom KMS path vs root path")
	}
}

// Mediums: Verifier-only store write guard, rune-safe UTF-8 truncation, FS symlink check, S3 pagination loop guard, sqlite EnsureColumn/dot-command/Float64, Ed25519 manifest/keyID checks.
func TestAudit_MediumHardeningSuite(t *testing.T) {
	// 1. Verifier-only store must reject writes across CAS, TraceDB, and MemoryWAL.
	signer, err := crypto.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	voStore, err := store.OpenWithOptions(t.TempDir(), store.StoreOptions{
		PublicKeyHex: signer.PublicKeyHex(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := voStore.CAS.PutSnapshot(schema.ContextSnapshot{Model: "m"}); !errors.Is(err, store.ErrReadOnlyStore) {
		t.Fatalf("expected ErrReadOnlyStore on CAS.PutSnapshot, got %v", err)
	}
	if _, err := voStore.Traces.RecordSpans([]schema.Span{{TraceID: "t", SpanID: "s", Name: "n", StartTime: time.Now().UTC()}}); !errors.Is(err, store.ErrReadOnlyStore) {
		t.Fatalf("expected ErrReadOnlyStore on TraceDB.RecordSpans, got %v", err)
	}
	if _, err := voStore.WAL.Append(store.WALAppendInput{MemoryID: "m", Content: "x"}); !errors.Is(err, store.ErrReadOnlyStore) {
		t.Fatalf("expected ErrReadOnlyStore on MemoryWAL.Append, got %v", err)
	}

	// 2. MemoryWAL rune-safe UTF-8 truncation.
	fs, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	longUTF8 := strings.Repeat("🔥界", 80) // 160 runes, > 120
	rec, err := fs.WAL.Append(store.WALAppendInput{
		MemoryID: "mem_utf8", Operation: schema.WALInsert,
		OriginTraceID: "t1", OriginSpanID: "s1", SourceURI: "src://u",
		TrustLevel: schema.TrustInternalTrusted, Content: longUTF8,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !utf8.ValidString(rec.ContentPreview) {
		t.Fatalf("ContentPreview is invalid UTF-8: %q", rec.ContentPreview)
	}
	if len([]rune(rec.ContentPreview)) != 120 {
		t.Fatalf("expected 120 runes in ContentPreview, got %d", len([]rune(rec.ContentPreview)))
	}

	// 3. FSObjectBackend symlink rejection & write-once immutability.
	casDir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	fsBack, err := store.NewFSObjectBackend(casDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(casDir, "evil.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := fsBack.GetObject(context.Background(), "evil.json"); err == nil {
		t.Fatalf("expected FSObjectBackend.GetObject to reject symlink")
	}

	// 4. S3HTTPBackend pagination loop guard.
	s3Loop, err := store.NewS3HTTPBackend(store.S3Config{
		Endpoint: "https://s3.us-east-1.amazonaws.com",
		Bucket:   "b",
		Client: &http.Client{Transport: cryptoStoreRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			xmlBody := `<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>same-tok</NextContinuationToken><Contents><Key>k1</Key></Contents></ListBucketResult>`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(xmlBody)), Header: make(http.Header)}, nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s3Loop.ListKeys(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "loop") {
		t.Fatalf("expected pagination loop error, got %v", err)
	}

	// 5. sqlite.EnsureColumn identifier allowlist, dot-command rejection, and Float64 NaN/Inf.
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureColumn("users; DROP TABLE users;--", "col", "TEXT"); err == nil {
		t.Fatalf("expected EnsureColumn to reject SQLi table identifier")
	}
	if err := db.EnsureColumn("users", "col", "TEXT; DROP TABLE users;"); err == nil {
		t.Fatalf("expected EnsureColumn to reject unsafe colDef")
	}
	if err := db.Exec(".shell echo pwned"); err == nil {
		t.Fatalf("expected Exec to reject sqlite dot-command")
	}
	if sqlite.Float64(math.NaN()) != "NULL" || sqlite.Float64(math.Inf(1)) != "NULL" {
		t.Fatalf("expected NaN/Inf to encode as NULL")
	}

	// 6. Ed25519 VerifyManifest schema & keyID checks, VerifyDetachedString keyID check.
	m, err := signer.SignHash("cas_snapshot", hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32)), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	badSchema := m
	badSchema.Schema = "wrong.schema"
	if err := crypto.VerifyManifest(badSchema, "cas_snapshot", m.ArtifactHash, signer.PublicKeyHex()); !errors.Is(err, crypto.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for wrong schema, got %v", err)
	}
	badKeyID := m
	badKeyID.SignerKeyID = "ed25519-000000000000"
	if err := crypto.VerifyManifest(badKeyID, "cas_snapshot", m.ArtifactHash, signer.PublicKeyHex()); !errors.Is(err, crypto.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for mismatched signer_key_id, got %v", err)
	}
	compact, err := signer.SignDetachedString("wal_record", m.ArtifactHash)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(compact, ":")
	forgedCompact := "ed25519-000000000000:" + parts[1] + ":" + parts[2]
	if err := crypto.VerifyDetachedString(forgedCompact, "wal_record", m.ArtifactHash, signer.PublicKeyHex()); !errors.Is(err, crypto.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for forged compact keyID, got %v", err)
	}
}
