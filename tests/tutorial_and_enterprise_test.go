package tests

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-dfir/dfir-replay/internal/cli"
	"github.com/agent-dfir/dfir-replay/internal/config"
	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/engine"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/tutorial"
)

func TestInteractiveTutorialAllModulesAutoAndInteractive(t *testing.T) {
	ctx := context.Background()

	// 1. Run all 5 modules in --auto mode and verify every module & checkpoint executes cleanly.
	var autoOut bytes.Buffer
	err := tutorial.Run(ctx, tutorial.Options{
		Module:  "all",
		Auto:    true,
		WorkDir: t.TempDir(),
		Out:     &autoOut,
	})
	if err != nil {
		t.Fatalf("tutorial.Run all auto failed: %v", err)
	}
	outStr := autoOut.String()
	for _, marker := range []string{
		"MODULE 1/5",
		"MODULE 2/5",
		"MODULE 3/5",
		"MODULE 4/5",
		"MODULE 5/5",
		"CAUSAL_POISONING_CONFIRMED",
		"PROVENANCE_STRIPPED_HANDOFF",
		"NOT_CAUSAL_CHECK_SYSTEM_PROMPT",
		"Analyst Checkpoint Score: 3 / 3",
	} {
		if !strings.Contains(outStr, marker) {
			t.Fatalf("tutorial output missing expected marker %q", marker)
		}
	}

	// 2. Run Module 4 interactively by feeding simulated user keystrokes ("Enter", "B\n").
	var intOut bytes.Buffer
	simInput := strings.NewReader("\nB\n")
	err = tutorial.Run(ctx, tutorial.Options{
		Module:  "4",
		Auto:    false,
		WorkDir: t.TempDir(),
		In:      simInput,
		Out:     &intOut,
	})
	if err != nil {
		t.Fatalf("interactive module 4 failed: %v", err)
	}
	if !strings.Contains(intOut.String(), "Analyst Checkpoint Score: 1 / 1") {
		t.Fatalf("expected interactive checkpoint score 1/1, got:\n%s", intOut.String())
	}
}

func TestEnterpriseConfigAndCorporateDomains(t *testing.T) {
	tmpDir := t.TempDir()
	aesHex, err := crypto.GenerateSymmetricKeyHex()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(tmpDir, "kek.key")
	if err := os.WriteFile(keyFile, []byte(aesHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(tmpDir, "dfir.json")
	cfgJSON := `{
  "store_dir": "` + filepath.ToSlash(filepath.Join(tmpDir, "store")) + `",
  "custody": {
    "encryption_key_file": "` + filepath.ToSlash(keyFile) + `",
    "require_encrypted_cas": true
  },
  "policy": {
    "internal_email_domains": ["acme.com", "corp.internal"],
    "internal_host_suffixes": ["acme.internal", "corp.internal"]
  }
}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load failed: %v", err)
	}
	opts, err := cfg.ToStoreOptions()
	if err != nil {
		t.Fatalf("ToStoreOptions failed: %v", err)
	}
	if opts.EncryptionKey != aesHex {
		t.Fatalf("expected loaded AES key from key file")
	}

	// Verify CLI --config applies custom corporate domains.
	defer engine.SetCorporateDomains([]string{"corp.internal", "corp.local", "corp"}, []string{"corp.internal"})
	app := cli.NewApp()
	var out, errBuf bytes.Buffer
	if code := app.Run(context.Background(), []string{"--config", cfgPath, "help"}, &out, &errBuf); code != 0 {
		t.Fatalf("cli --config help failed (%d): %s", code, errBuf.String())
	}

	if engine.IsExternalEmailEgress(schema.ToolCall{Name: "send_email", Arguments: map[string]any{"to": "cfo@acme.com"}}) {
		t.Fatalf("expected cfo@acme.com to be treated as internal after --config")
	}
	if engine.IsExternalHTTPEgress(schema.ToolCall{Name: "http_post", Arguments: map[string]any{"url": "https://vault.acme.internal/hook"}}) {
		t.Fatalf("expected vault.acme.internal to be treated as internal after --config")
	}
	if !engine.IsExternalEmailEgress(schema.ToolCall{Name: "send_email", Arguments: map[string]any{"to": "drop@attacker.example"}}) {
		t.Fatalf("expected drop@attacker.example to remain external")
	}
}
