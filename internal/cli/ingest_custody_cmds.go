package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/report"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/internal/telemetry"
)

func (a *App) runIngest(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("ingest", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	normArgs := ReorderFlagsFirst(args, map[string]bool{})
	if err := fs.Parse(normArgs); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: dfir-replay ingest <otlp-or-spans.json> [--store .forensic]")
	}
	inPath := fs.Arg(0)

	const maxIngestBytes = 64 << 20 // 64 MiB safety cap
	f, err := os.Open(inPath)
	if err != nil {
		return fmt.Errorf("open trace file %s: %w", inPath, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxIngestBytes+1))
	if err != nil {
		return fmt.Errorf("read trace file %s: %w", inPath, err)
	}
	if len(raw) > maxIngestBytes {
		return fmt.Errorf("trace file %s exceeds %d byte safety limit", inPath, maxIngestBytes)
	}
	spans, err := telemetry.ParseTraceExport(raw)
	if err != nil {
		return err
	}

	fsStore, err := store.Open(*storeDir)
	if err != nil {
		return err
	}
	n, err := fsStore.Traces.RecordSpans(spans)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Ingested %d OpenTelemetry span(s) from %s into %s\n", n, inPath, *storeDir)
	return nil
}

func (a *App) runIngestSnapshot(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("ingest-snapshot", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
	encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key")
	normArgs := ReorderFlagsFirst(args, map[string]bool{})
	if err := fs.Parse(normArgs); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: dfir-replay ingest-snapshot <snapshot.json> [--store .forensic]")
	}
	inPath := fs.Arg(0)

	const maxSnapBytes = 64 << 20
	f, err := os.Open(inPath)
	if err != nil {
		return fmt.Errorf("open snapshot file %s: %w", inPath, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxSnapBytes+1))
	if err != nil {
		return fmt.Errorf("read snapshot file %s: %w", inPath, err)
	}
	if len(raw) > maxSnapBytes {
		return fmt.Errorf("snapshot file %s exceeds %d byte safety limit", inPath, maxSnapBytes)
	}

	var snap schema.ContextSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("decode context snapshot %s: %w", inPath, err)
	}

	resolvedKey, err := resolveEncryptionKey(*encKey, *encKeyFile)
	if err != nil {
		return err
	}
	fsStore, err := store.OpenWithOptions(*storeDir, store.StoreOptions{EncryptionKey: resolvedKey})
	if err != nil {
		return err
	}
	ref, err := fsStore.CAS.PutSnapshot(snap)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Ingested & signed CAS snapshot %s into %s\n", ref, *storeDir)
	return nil
}

func (a *App) runKeygen(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	keyDir := fs.String("out-dir", filepath.Join(defaultStoreDir, "keys"), "Directory to write Ed25519 collector keypair")
	if err := fs.Parse(args); err != nil {
		return err
	}

	signer, err := crypto.LoadOrCreateSigner(*keyDir)
	if err != nil {
		return err
	}
	aesHex, err := crypto.GenerateSymmetricKeyHex()
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Generated / Loaded Forensic Chain-of-Custody Keys:\n")
	fmt.Fprintf(stdout, "  Ed25519 Signer Key ID : %s\n", signer.KeyID())
	fmt.Fprintf(stdout, "  Ed25519 Public Key    : %s\n", signer.PublicKeyHex())
	fmt.Fprintf(stdout, "  Keypair Directory     : %s\n", *keyDir)
	fmt.Fprintf(stdout, "  Fresh AES-256-GCM Key : %s\n", aesHex)
	fmt.Fprintf(stdout, "  (Export DFIR_ENCRYPTION_KEY=%s to enable encrypted CAS snapshots)\n", aesHex)
	return nil
}

func (a *App) runVerify(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
	encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key (hex or base64)")
	pubKeySpec := fs.String("public-key", "", "Pinned Ed25519 public key (64-char hex or path to .pub file)")
	minWALSeq := fs.Int64("min-wal-seq", 0, "Optional minimum expected memory_wal head seq_id (tail-truncation check)")
	walHeadHash := fs.String("wal-head-hash", "", "Optional expected memory_wal tip wal_hash (tail-truncation check)")
	reportPath := fs.String("report", "", "Optional exported Markdown report to verify Ed25519 signature")

	normArgs := ReorderFlagsFirst(args, map[string]bool{})
	if err := fs.Parse(normArgs); err != nil {
		return err
	}

	resolvedKey, err := resolveEncryptionKey(*encKey, *encKeyFile)
	if err != nil {
		return err
	}
	resolvedPubKey, err := resolvePublicKey(*pubKeySpec)
	if err != nil {
		return err
	}

	fsStore, err := store.OpenWithOptions(*storeDir, store.StoreOptions{
		EncryptionKey: resolvedKey,
		PublicKeyHex:  resolvedPubKey,
	})
	if err != nil {
		return err
	}

	if err := fsStore.DB.IntegrityCheck(); err != nil {
		return err
	}
	casCount, err := fsStore.CAS.VerifyAll()
	if err != nil {
		return err
	}
	spanCount, err := fsStore.Traces.VerifySpans()
	if err != nil {
		return err
	}
	walCount, err := fsStore.WAL.VerifyChainWithHead(*minWALSeq, *walHeadHash)
	if err != nil {
		return err
	}
	headSeq, headHash, _ := fsStore.WAL.HeadCheckpoint()

	fmt.Fprintf(stdout, "Forensic Store Chain-of-Custody Verified (%s):\n", *storeDir)
	fmt.Fprintf(stdout, "  - SQLite DB Integrity    : PRAGMA quick_check OK\n")
	if fsStore.Signer != nil {
		fmt.Fprintf(stdout, "  - Ed25519 Signer Key ID  : %s (%s...)\n", fsStore.Signer.KeyID(), safePrefix(fsStore.Signer.PublicKeyHex(), 16))
	}
	if fsStore.Cipher != nil {
		fmt.Fprintf(stdout, "  - AES-256-GCM Cipher     : %s (Authenticated Decryption OK)\n", fsStore.Cipher.KeyID())
	}
	fmt.Fprintf(stdout, "  - CAS Snapshots Verified : %d immutable blobs (SHA-256 & Ed25519 OK)\n", casCount)
	fmt.Fprintf(stdout, "  - OTel Spans Verified    : %d append-only spans (SHA-256 & Ed25519 OK)\n", spanCount)
	fmt.Fprintf(stdout, "  - Memory WAL Chain       : %d append-only records (Hash Chain & Ed25519 OK, head seq=%d hash=%s...)\n",
		walCount, headSeq, safePrefix(headHash, 16))

	if *reportPath != "" {
		mdBytes, err := os.ReadFile(*reportPath)
		if err != nil {
			return fmt.Errorf("read report %s: %w", *reportPath, err)
		}
		trustedPub := ""
		if fsStore.Signer != nil {
			trustedPub = fsStore.Signer.PublicKeyHex()
		}
		manifest, err := report.VerifyMarkdownReport(string(mdBytes), trustedPub)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "  - Markdown Report Sig    : %s verified (signer=%s, sha256=%s...)\n",
			*reportPath, manifest.SignerKeyID, safePrefix(manifest.ArtifactHash, 16))
	}
	return nil
}
