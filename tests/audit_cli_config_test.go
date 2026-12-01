package tests

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/cli"
	"github.com/agent-dfir/dfir-replay/internal/config"
	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/internal/tutorial"
)

func TestAuditConfigLoadRejectsUnknownFieldsAndPartialS3(t *testing.T) {
	tmpDir := t.TempDir()

	unknownPath := filepath.Join(tmpDir, "unknown.json")
	if err := os.WriteFile(unknownPath, []byte(`{"store_dir": ".forensic", "bogus_key": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(unknownPath); err == nil {
		t.Fatalf("expected config.Load to reject unknown JSON field")
	}

	partialS3Path := filepath.Join(tmpDir, "partial-s3.json")
	if err := os.WriteFile(partialS3Path, []byte(`{"store_dir": ".forensic", "s3": {"endpoint": "http://127.0.0.1:9000"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(partialS3Path); err == nil {
		t.Fatalf("expected config.Load to reject partial s3 config missing bucket")
	}
}

func TestAuditEnterpriseConfigRequireEncryptedCASFailsClosed(t *testing.T) {
	t.Setenv("DFIR_ENCRYPTION_KEY", "")
	t.Setenv("DFIR_KMS_PROVIDER", "")
	t.Setenv("DFIR_CONFIG_FILE", "")

	tmpDir := t.TempDir()
	storeDir := filepath.Join(tmpDir, "store")
	if _, err := store.Open(storeDir); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(tmpDir, "strict.json")
	cfgJSON := `{
  "store_dir": "` + filepath.ToSlash(storeDir) + `",
  "custody": {
    "require_encrypted_cas": true
  }
}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	app := cli.NewApp()
	for _, argv := range [][]string{
		{"--config", cfgPath, "verify"},
		{"verify", "--config", cfgPath},
		{"--config=" + cfgPath, "wal-diff", "--all"},
		{"-config=" + cfgPath, "trace", "deadbeef"},
	} {
		var out, errBuf bytes.Buffer
		code := app.Run(context.Background(), argv, &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected fail-closed exit code for %v, got 0 (stdout=%s)", argv, out.String())
		}
		if !strings.Contains(errBuf.String(), "requires encrypted CAS") {
			t.Fatalf("expected encrypted CAS policy error for %v, got stderr: %s", argv, errBuf.String())
		}
	}
}

func TestAuditEnterpriseConfigEncryptionKeyAndPinnedPubKeyApplied(t *testing.T) {
	t.Setenv("DFIR_ENCRYPTION_KEY", "")
	t.Setenv("DFIR_KMS_PROVIDER", "")
	t.Setenv("DFIR_SIGNING_PRIVATE_KEY", "")
	t.Setenv("DFIR_CONFIG_FILE", "")

	tmpDir := t.TempDir()
	storeDir := filepath.Join(tmpDir, "store")

	aesHex, err := crypto.GenerateSymmetricKeyHex()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(tmpDir, "aes.key")
	if err := os.WriteFile(keyFile, []byte(aesHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Create an encrypted store with one signed CAS snapshot and one signed span.
	st, err := store.OpenWithOptions(storeDir, store.StoreOptions{EncryptionKey: aesHex})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := st.CAS.PutSnapshot(schema.ContextSnapshot{
		SchemaVersion: "dfir.cas.v1",
		SystemPrompt:  "audit test prompt",
		Messages:      []schema.ChatMessage{{Role: "user", Content: "hello"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ref, "cas+enc://") {
		t.Fatalf("expected encrypted cas+enc:// ref, got %s", ref)
	}

	// Write the real public key and a different (wrong) public key to files.
	goodPubFile := filepath.Join(tmpDir, "good.pub")
	if err := os.WriteFile(goodPubFile, []byte(st.Signer.PublicKeyHex()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	otherSigner, err := crypto.LoadOrCreateSigner(filepath.Join(tmpDir, "other-keys"))
	if err != nil {
		t.Fatal(err)
	}
	badPubFile := filepath.Join(tmpDir, "bad.pub")
	if err := os.WriteFile(badPubFile, []byte(otherSigner.PublicKeyHex()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Valid config with encryption_key_file + pinned_public_key_file succeeds on verify.
	goodCfg := filepath.Join(tmpDir, "good.json")
	if err := os.WriteFile(goodCfg, []byte(`{
  "store_dir": "`+filepath.ToSlash(storeDir)+`",
  "custody": {
    "encryption_key_file": "`+filepath.ToSlash(keyFile)+`",
    "pinned_public_key_file": "`+filepath.ToSlash(goodPubFile)+`",
    "require_encrypted_cas": true
  },
  "retention": {
    "require_signed_spans": true
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	app := cli.NewApp()
	var out, errBuf bytes.Buffer
	if code := app.Run(context.Background(), []string{"verify", "--config", goodCfg}, &out, &errBuf); code != 0 {
		t.Fatalf("verify with valid enterprise config failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "AES-256-GCM Cipher") {
		t.Fatalf("expected AES-256-GCM Cipher in verify output, got:\n%s", out.String())
	}

	// 2. Wrong pinned_public_key_file fails verification (proves pinned_public_key_file is wired).
	badCfg := filepath.Join(tmpDir, "bad.json")
	if err := os.WriteFile(badCfg, []byte(`{
  "store_dir": "`+filepath.ToSlash(storeDir)+`",
  "custody": {
    "encryption_key_file": "`+filepath.ToSlash(keyFile)+`",
    "pinned_public_key_file": "`+filepath.ToSlash(badPubFile)+`",
    "require_encrypted_cas": true
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := app.Run(context.Background(), []string{"--config", badCfg, "verify"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected verify to fail with wrong pinned_public_key_file, got exit 0:\n%s", out.String())
	}

	// 3. require_signed_spans=true fails closed on write command when store is verifier-only.
	snapPath := filepath.Join(tmpDir, "snap.json")
	if err := os.WriteFile(snapPath, []byte(`{"schema_version":"dfir.cas.v1","system_prompt":"test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := app.Run(context.Background(), []string{"--config", goodCfg, "ingest-snapshot", snapPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected ingest-snapshot to fail closed with require_signed_spans in verifier-only mode")
	}
	if !strings.Contains(errBuf.String(), "require_signed_spans") {
		t.Fatalf("expected require_signed_spans error, got: %s", errBuf.String())
	}
}

func TestAuditReorderFlagsFirstEdgeCases(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		boolFlags map[string]bool
		want      []string
	}{
		{
			name:      "hyphen-prefixed flag value after positional",
			args:      []string{"span123", "--arg-regex", "-secret", "--trials", "10"},
			boolFlags: map[string]bool{},
			want:      []string{"--arg-regex", "-secret", "--trials", "10", "span123"},
		},
		{
			name:      "negative integer flag value",
			args:      []string{"--min-wal-seq", "-1", "--store", ".forensic"},
			boolFlags: map[string]bool{},
			want:      []string{"--min-wal-seq", "-1", "--store", ".forensic"},
		},
		{
			name:      "preserves double-dash before hyphen-prefixed positional",
			args:      []string{"--store", ".forensic", "--", "-trace.json"},
			boolFlags: map[string]bool{},
			want:      []string{"--store", ".forensic", "--", "-trace.json"},
		},
		{
			name:      "positional before and after double-dash",
			args:      []string{"pos1", "--store", ".forensic", "--", "-pos2", "--not-a-flag"},
			boolFlags: map[string]bool{},
			want:      []string{"--store", ".forensic", "--", "pos1", "-pos2", "--not-a-flag"},
		},
		{
			name:      "bool flag does not consume next token",
			args:      []string{"span123", "--sweep", "--store", ".forensic"},
			boolFlags: map[string]bool{"sweep": true},
			want:      []string{"--sweep", "--store", ".forensic", "span123"},
		},
		{
			name:      "help flag treated as bool",
			args:      []string{"span123", "--help"},
			boolFlags: map[string]bool{},
			want:      []string{"--help", "span123"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := cli.ReorderFlagsFirst(tc.args, tc.boolFlags)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ReorderFlagsFirst(%v) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

func TestAuditSubcommandHelpReturnsZeroAndUsesInjectedStderr(t *testing.T) {
	t.Setenv("DFIR_CONFIG_FILE", "")
	app := cli.NewApp()
	subcmds := []string{
		"trace", "ablate", "export-report", "wal-diff",
		"ingest", "ingest-snapshot", "keygen", "verify",
		"serve", "proxy", "ui", "export-siem", "eval",
	}
	for _, sub := range subcmds {
		for _, flagTok := range []string{"-h", "--help"} {
			var out, errBuf bytes.Buffer
			code := app.Run(context.Background(), []string{sub, flagTok}, &out, &errBuf)
			if code != 0 {
				t.Fatalf("%s %s returned exit code %d, want 0 (stderr=%s)", sub, flagTok, code, errBuf.String())
			}
			if !strings.Contains(errBuf.String(), "Usage of "+sub) {
				t.Fatalf("%s %s did not write usage to injected stderr, got: %q", sub, flagTok, errBuf.String())
			}
		}
	}
}

func TestAuditExportReportFilePermissions0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions check")
	}
	t.Setenv("DFIR_CONFIG_FILE", "")
	tmpDir := t.TempDir()
	storeDir := filepath.Join(tmpDir, "store")
	st, err := store.Open(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := st.Traces.RecordSpans([]schema.Span{{
		TraceID:   "aaaaaaaaaaaaaaaa1111111111111111",
		SpanID:    "bbbbbbbb11111111",
		Name:      "tool.call",
		StartTime: now,
		EndTime:   now.Add(time.Millisecond),
		Attributes: map[string]any{
			schema.AttrDFIRTrustLevel: string(schema.TrustInternalTrusted),
		},
	}}); err != nil {
		t.Fatal(err)
	}

	outFile := filepath.Join(tmpDir, "report.md")
	app := cli.NewApp()
	var out, errBuf bytes.Buffer
	code := app.Run(context.Background(), []string{
		"export-report", "aaaaaaaaaaaaaaaa1111111111111111",
		"--store", storeDir,
		"--skip-ablation",
		"--out", outFile,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("export-report failed (%d): %s", code, errBuf.String())
	}

	info, err := os.Stat(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected report file mode 0600, got %04o", perm)
	}
}

func TestAuditTutorialRejectsUnknownModule(t *testing.T) {
	var out bytes.Buffer
	err := tutorial.Run(context.Background(), tutorial.Options{
		Module:  "99",
		Auto:    true,
		WorkDir: t.TempDir(),
		Out:     &out,
	})
	if err == nil {
		t.Fatalf("expected tutorial.Run to fail on unknown module 99")
	}
}
