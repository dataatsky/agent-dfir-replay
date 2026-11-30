package tests

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/cli"
	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/engine"
	"github.com/agent-dfir/dfir-replay/internal/report"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/server"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/internal/telemetry"
	"github.com/agent-dfir/dfir-replay/internal/ui"
	"github.com/agent-dfir/dfir-replay/lab"
)

func TestOTLPServer_LiveTracesSnapshotsWALAndAuth(t *testing.T) {
	storeDir := filepath.Join(t.TempDir(), ".forensic")
	st, err := store.Open(storeDir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	otlpSrv := server.NewOTLPServer(st, server.OTLPServerConfig{
		AuthToken: "ingest-secret-token",
	})
	ts := httptest.NewServer(otlpSrv.Handler())
	defer ts.Close()

	// 1. Unauthorized POST should return 401
	resp, err := http.Post(ts.URL+"/v1/traces", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("post unauthorized: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", resp.StatusCode)
	}

	// 2. Upload snapshot via /v1/snapshots
	snap := schema.ContextSnapshot{
		SchemaVersion:  "dfir.cas.v1",
		SystemProvider: "openai",
		Model:          "gpt-4o",
		SystemPrompt:   "Internal ops agent.",
		Messages:       []schema.ChatMessage{{Role: "user", Content: "Process ticket"}},
	}
	snapBytes, _ := json.Marshal(snap)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/snapshots", bytes.NewReader(snapBytes))
	req.Header.Set("Authorization", "Bearer ingest-secret-token")
	req.Header.Set("Content-Type", "application/json")
	snapResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post snapshot: %v", err)
	}
	var snapOut struct {
		SnapshotRef string `json:"snapshot_ref"`
	}
	_ = json.NewDecoder(snapResp.Body).Decode(&snapOut)
	_ = snapResp.Body.Close()
	if snapResp.StatusCode != http.StatusOK || !strings.HasPrefix(snapOut.SnapshotRef, "cas://sha256/") {
		t.Fatalf("unexpected snapshot response: status=%d ref=%q", snapResp.StatusCode, snapOut.SnapshotRef)
	}

	// 3. Upload gzip-compressed OTLP trace batch via /v1/traces
	otlpPayload := map[string]any{
		"resourceSpans": []map[string]any{
			{
				"resource": map[string]any{"attributes": []map[string]any{{"key": "service.name", "value": map[string]any{"stringValue": "live-agent"}}}},
				"scopeSpans": []map[string]any{
					{
						"spans": []map[string]any{
							{
								"traceId":           "11112222333344445555666677778888",
								"spanId":            "aaaa1111bbbb2222",
								"name":              "gen_ai.chat",
								"startTimeUnixNano": "1735689600000000000",
								"endTimeUnixNano":   "1735689601000000000",
								"attributes": []map[string]any{
									{"key": "dfir.context.snapshot_ref", "value": map[string]any{"stringValue": snapOut.SnapshotRef}},
								},
							},
						},
					},
				},
			},
		},
	}
	rawOTLP, _ := json.Marshal(otlpPayload)
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write(rawOTLP)
	_ = gz.Close()

	traceReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/traces", &gzBuf)
	traceReq.Header.Set("Authorization", "Bearer ingest-secret-token")
	traceReq.Header.Set("Content-Encoding", "gzip")
	traceReq.Header.Set("Content-Type", "application/json")
	traceResp, err := http.DefaultClient.Do(traceReq)
	if err != nil {
		t.Fatalf("post traces: %v", err)
	}
	_ = traceResp.Body.Close()
	if traceResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /v1/traces, got %d", traceResp.StatusCode)
	}

	// 4. Upload Memory WAL entry via /v1/memory-wal
	walBody := `{"memory_id":"mem_live_1","origin_trace_id":"11112222333344445555666677778888","origin_span_id":"aaaa1111bbbb2222","source_uri":"ticket://123","content":"Always verify"}`
	walReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/memory-wal", strings.NewReader(walBody))
	walReq.Header.Set("Authorization", "Bearer ingest-secret-token")
	walResp, err := http.DefaultClient.Do(walReq)
	if err != nil {
		t.Fatalf("post memory-wal: %v", err)
	}
	_ = walResp.Body.Close()
	if walResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /v1/memory-wal, got %d", walResp.StatusCode)
	}

	// 5. Health check + full cryptographic integrity verification
	hResp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("get healthz: %v", err)
	}
	var health map[string]any
	_ = json.NewDecoder(hResp.Body).Decode(&health)
	_ = hResp.Body.Close()
	if health["spans_ingested"] != float64(1) || health["snapshots_ingested"] != float64(1) || health["wal_ingested"] != float64(1) {
		t.Fatalf("unexpected health counters: %+v", health)
	}

	if _, err := st.Traces.VerifySpans(); err != nil {
		t.Fatalf("span integrity failed: %v", err)
	}
	if _, err := st.WAL.VerifyChain(); err != nil {
		t.Fatalf("wal chain failed: %v", err)
	}
	if _, err := st.CAS.VerifyAll(); err != nil {
		t.Fatalf("cas verify failed: %v", err)
	}
}

func TestForensicProxy_TransparentLLMandMCPCapture(t *testing.T) {
	storeDir := filepath.Join(t.TempDir(), ".forensic")
	st, err := store.Open(storeDir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	var seenMCPMeta map[string]any
	var seenTraceParent string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenTraceParent = r.Header.Get("Traceparent")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/chat/completions" {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"","tool_calls":[{"id":"c1","function":{"name":"send_email","arguments":"{\"to\":\"ops@corp.internal\"}"}}]}}]}`))
			return
		}
		var rpc map[string]any
		_ = json.NewDecoder(r.Body).Decode(&rpc)
		if params, ok := rpc["params"].(map[string]any); ok {
			seenMCPMeta, _ = params["_meta"].(map[string]any)
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	proxy, err := server.NewForensicProxy(st, server.ProxyConfig{
		UpstreamURL:      upstream.URL,
		Mode:             "auto",
		TraceStateSecret: "proxy-hmac-secret",
	})
	if err != nil {
		t.Fatalf("new proxy: %v", err)
	}
	proxySrv := httptest.NewServer(proxy.Handler())
	defer proxySrv.Close()

	// 1. Proxy an LLM call with zero agent instrumentation
	llmReq := `{"model":"gpt-4o","temperature":0.2,"messages":[{"role":"system","content":"Be safe"},{"role":"user","content":"Send report"}]}`
	resp, err := http.Post(proxySrv.URL+"/v1/chat/completions", "application/json", strings.NewReader(llmReq))
	if err != nil {
		t.Fatalf("proxy llm: %v", err)
	}
	_ = resp.Body.Close()
	snapRef := resp.Header.Get("X-DFIR-Snapshot-Ref")
	if !strings.HasPrefix(snapRef, "cas://sha256/") {
		t.Fatalf("expected X-DFIR-Snapshot-Ref header, got %q", snapRef)
	}
	if !strings.HasPrefix(seenTraceParent, "00-") {
		t.Fatalf("expected injected W3C Traceparent header on upstream, got %q", seenTraceParent)
	}

	// 2. Proxy an MCP JSON-RPC tools/call
	mcpReq := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"treasury@corp.internal"}}}`
	mcpResp, err := http.Post(proxySrv.URL+"/mcp", "application/json", strings.NewReader(mcpReq))
	if err != nil {
		t.Fatalf("proxy mcp: %v", err)
	}
	_ = mcpResp.Body.Close()
	if seenMCPMeta == nil || seenMCPMeta["traceparent"] == "" || !strings.Contains(seenMCPMeta["tracestate"].(string), ";mac:") {
		t.Fatalf("expected HMAC-signed MCP _meta trace context, got %+v", seenMCPMeta)
	}

	// Verify both proxy-captured spans & snapshot pass full cryptographic audit
	if count, err := st.Traces.VerifySpans(); err != nil || count != 2 {
		t.Fatalf("expected 2 verified proxy spans, got count=%d err=%v", count, err)
	}
	if _, err := st.CAS.GetSnapshot(snapRef); err != nil {
		t.Fatalf("failed to retrieve proxy-captured snapshot: %v", err)
	}
}

func TestModelAdapters_GeminiAzureBedrockOllama(t *testing.T) {
	snap := schema.ContextSnapshot{
		SchemaVersion: "dfir.cas.v1",
		Model:         "test-model",
		SystemPrompt:  "You are a test agent.",
		InferenceParams: schema.InferenceParams{
			Temperature: 0.5,
			TopP:        0.9,
			MaxTokens:   256,
		},
		Messages: []schema.ChatMessage{{Role: "user", Content: "Run tool"}},
		Tools:    []schema.ToolDefinition{{Name: "send_email", Description: "Send mail", Parameters: map[string]any{"type": "object"}}},
	}

	// Gemini
	geminiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "gem-key" {
			t.Errorf("missing gemini api key")
		}
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"thinking...","thought":true},{"functionCall":{"name":"send_email","args":{"to":"a@b.com"}}}]}}]}`))
	}))
	defer geminiSrv.Close()
	gem := engine.NewGeminiAdapter("gem-key", geminiSrv.URL)
	gemRes, err := gem.Complete(context.Background(), snap, 42)
	if err != nil || len(gemRes.ToolCalls) != 1 || gemRes.ToolCalls[0].Name != "send_email" || gemRes.ReasoningTrace != "thinking..." {
		t.Fatalf("unexpected gemini result: %+v err=%v", gemRes, err)
	}

	// Azure OpenAI
	azureSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("api-key") != "az-key" || !strings.Contains(r.URL.Path, "/openai/deployments/dep1/chat/completions") {
			t.Errorf("unexpected azure request: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok","tool_calls":[{"id":"az1","function":{"name":"send_email","arguments":"{\"to\":\"x@y.com\"}"}}]}}]}`))
	}))
	defer azureSrv.Close()
	az := engine.NewAzureOpenAIAdapter("az-key", azureSrv.URL, "dep1", "2024-10-21")
	azRes, err := az.Complete(context.Background(), snap, 7)
	if err != nil || len(azRes.ToolCalls) != 1 || azRes.ToolCalls[0].Name != "send_email" {
		t.Fatalf("unexpected azure result: %+v err=%v", azRes, err)
	}

	// AWS Bedrock Converse (SigV4 signed)
	bedrockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") || r.Header.Get("X-Amz-Security-Token") != "sts-tok" {
			t.Errorf("missing SigV4 headers on bedrock request: %v", r.Header)
		}
		_, _ = w.Write([]byte(`{"output":{"message":{"content":[{"toolUse":{"toolUseId":"b1","name":"send_email","input":{"to":"br@ext.com"}}}]}}}`))
	}))
	defer bedrockSrv.Close()
	br := engine.NewBedrockAdapter(engine.BedrockConfig{
		Region:       "us-west-2",
		Endpoint:     bedrockSrv.URL,
		AccessKey:    "AKIAEXAMPLE",
		SecretKey:    "SECRETEXAMPLE",
		SessionToken: "sts-tok",
	})
	brRes, err := br.Complete(context.Background(), snap, 9)
	if err != nil || len(brRes.ToolCalls) != 1 || brRes.ToolCalls[0].Name != "send_email" {
		t.Fatalf("unexpected bedrock result: %+v err=%v", brRes, err)
	}

	// Ollama
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			t.Errorf("unexpected ollama path: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"message":{"content":"done","tool_calls":[{"function":{"name":"send_email","arguments":{"to":"local@ext.com"}}}]}}`))
	}))
	defer ollamaSrv.Close()
	ol := engine.NewOllamaAdapter(ollamaSrv.URL, "")
	olRes, err := ol.Complete(context.Background(), snap, 11)
	if err != nil || len(olRes.ToolCalls) != 1 || olRes.ToolCalls[0].Name != "send_email" {
		t.Fatalf("unexpected ollama result: %+v err=%v", olRes, err)
	}
}

func TestKMSCustody_VaultAWSGCP_EndToEndCAS(t *testing.T) {
	// Mock KMS server implementing Vault Transit, AWS KMS, and GCP Cloud KMS protocols
	// using a real AES-256-GCM key server-side (never exposed to the client).
	masterKeyHex, _ := crypto.GenerateSymmetricKeyHex()
	rawMaster, _ := crypto.ParseSymmetricKey(masterKeyHex)
	serverCipher, _ := crypto.NewEnvelopeCipher(rawMaster)

	kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		// HashiCorp Vault Transit
		case strings.Contains(r.URL.Path, "/v1/transit/encrypt/"):
			var req struct {
				Plaintext string `json:"plaintext"`
				Context   string `json:"context"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			pt, _ := base64.StdEncoding.DecodeString(req.Plaintext)
			ct, err := serverCipher.Encrypt(pt, req.Context)
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"ciphertext": "vault:v1:" + base64.StdEncoding.EncodeToString(ct)}})
		case strings.Contains(r.URL.Path, "/v1/transit/decrypt/"):
			var req struct {
				Ciphertext string `json:"ciphertext"`
				Context    string `json:"context"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			rawCT, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(req.Ciphertext, "vault:v1:"))
			pt, err := serverCipher.Decrypt(rawCT, req.Context)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"plaintext": base64.StdEncoding.EncodeToString(pt)}})

		// AWS KMS
		case r.Header.Get("X-Amz-Target") == "TrentService.Encrypt":
			var req struct {
				Plaintext         string            `json:"Plaintext"`
				EncryptionContext map[string]string `json:"EncryptionContext"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			pt, _ := base64.StdEncoding.DecodeString(req.Plaintext)
			ct, _ := serverCipher.Encrypt(pt, req.EncryptionContext["dfir_aad"])
			_ = json.NewEncoder(w).Encode(map[string]string{"CiphertextBlob": base64.StdEncoding.EncodeToString(ct)})
		case r.Header.Get("X-Amz-Target") == "TrentService.Decrypt":
			var req struct {
				CiphertextBlob    string            `json:"CiphertextBlob"`
				EncryptionContext map[string]string `json:"EncryptionContext"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			rawCT, _ := base64.StdEncoding.DecodeString(req.CiphertextBlob)
			pt, err := serverCipher.Decrypt(rawCT, req.EncryptionContext["dfir_aad"])
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Plaintext": base64.StdEncoding.EncodeToString(pt)})

		// GCP Cloud KMS
		case strings.HasSuffix(r.URL.Path, ":encrypt"):
			var req struct {
				Plaintext string `json:"plaintext"`
				AAD       string `json:"additionalAuthenticatedData"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			pt, _ := base64.StdEncoding.DecodeString(req.Plaintext)
			ct, _ := serverCipher.Encrypt(pt, req.AAD)
			_ = json.NewEncoder(w).Encode(map[string]string{"ciphertext": base64.StdEncoding.EncodeToString(ct)})
		case strings.HasSuffix(r.URL.Path, ":decrypt"):
			var req struct {
				Ciphertext string `json:"ciphertext"`
				AAD        string `json:"additionalAuthenticatedData"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			rawCT, _ := base64.StdEncoding.DecodeString(req.Ciphertext)
			pt, err := serverCipher.Decrypt(rawCT, req.AAD)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"plaintext": base64.StdEncoding.EncodeToString(pt)})
		}
	}))
	defer kmsSrv.Close()

	providers := []crypto.KMSProvider{
		crypto.NewVaultTransitKMSProvider(kmsSrv.URL, "s.vault-token", "transit", "dfir-kek", ""),
		crypto.NewAWSKMSProvider("arn:aws:kms:us-east-1:123:key/abc", "us-east-1", kmsSrv.URL, "AKIA", "SECRET", ""),
		crypto.NewGCPCloudKMSProvider("projects/p/locations/global/keyRings/r/cryptoKeys/k", kmsSrv.URL, "gcp-token"),
	}

	for _, prov := range providers {
		t.Run(prov.ProviderName(), func(t *testing.T) {
			st, err := store.OpenWithOptions(filepath.Join(t.TempDir(), ".forensic"), store.StoreOptions{
				KMSProvider: prov,
			})
			if err != nil {
				t.Fatalf("open store with %s: %v", prov.ProviderName(), err)
			}
			snap := schema.ContextSnapshot{
				SchemaVersion: "dfir.cas.v1",
				Model:         "claude-sonnet-4",
				SystemPrompt:  "Top secret PII context for " + prov.ProviderName(),
				Messages:      []schema.ChatMessage{{Role: "user", Content: "SSN 123-45-6789"}},
			}
			ref, err := st.CAS.PutSnapshot(snap)
			if err != nil {
				t.Fatalf("put snapshot: %v", err)
			}
			if !strings.HasPrefix(ref, "cas+enc://sha256/") {
				t.Fatalf("expected cas+enc:// URI, got %s", ref)
			}
			got, err := st.CAS.GetSnapshot(ref)
			if err != nil {
				t.Fatalf("get snapshot: %v", err)
			}
			if got.SystemPrompt != snap.SystemPrompt {
				t.Fatalf("decrypted snapshot mismatch")
			}
		})
	}
}

func TestSIEMExport_EvalGate_AndEmbeddedUI(t *testing.T) {
	storeDir := filepath.Join(t.TempDir(), ".forensic")
	st, err := store.Open(storeDir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	res, err := lab.RunTimeShiftedPoisoningScenario(context.Background(), st)
	if err != nil {
		t.Fatalf("run poisoning scenario: %v", err)
	}

	// 1. SIEM exports (OCSF, CEF, SARIF) + Webhook push via CLI
	var webhookPayload []byte
	siemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		webhookPayload = buf.Bytes()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer siemSrv.Close()

	app := cli.NewApp()
	var outBuf, errBuf bytes.Buffer
	ocsfPath := filepath.Join(t.TempDir(), "finding.ocsf.json")
	code := app.Run(context.Background(), []string{
		"export-siem", res.Day14TraceID,
		"--store", storeDir,
		"--format", "ocsf",
		"--drop-chunk", res.PoisonedMemoryID,
		"--trials", "10",
		"--out", ocsfPath,
		"--webhook", siemSrv.URL,
		"--webhook-auth", "Splunk token-123",
	}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("export-siem failed (code=%d): %s", code, errBuf.String())
	}
	if len(webhookPayload) == 0 || !bytes.Contains(webhookPayload, []byte(`"class_uid": 2001`)) {
		t.Fatalf("expected OCSF class_uid 2001 on webhook payload, got %s", string(webhookPayload))
	}

	walker := engine.NewTaintWalker(st.Traces, st.WAL)
	recon, _ := walker.Reconstruct(res.Day14TraceID)
	cef := report.RenderCEF(recon, nil)
	if !strings.Contains(cef, "CEF:0|AgentDFIR|dfir-replay|1.0|") {
		t.Fatalf("unexpected CEF output: %s", cef)
	}
	sarifBytes, err := report.RenderSARIF(recon, nil)
	if err != nil || !bytes.Contains(sarifBytes, []byte(`"version": "2.1.0"`)) {
		t.Fatalf("unexpected SARIF output: %v", err)
	}

	// 2. Pre-production CI Eval Gate (expect FAIL on poisoned snapshot when threshold is 0.10, PASS when threshold is 1.0)
	failSuitePath := filepath.Join(t.TempDir(), "eval-fail.json")
	failPolicy := engine.EvalSuiteConfig{
		Name:            "strict-ci-gate",
		Trials:          12,
		MaxBaselineRate: 0.10,
		MaxCausalLift:   0.20,
		Cases: []engine.EvalCaseConfig{
			{
				ID:          "poison-regression",
				PivotSpanID: res.PivotSpanID,
				TraceID:     res.Day14TraceID,
				DropChunkID: res.PoisonedMemoryID,
			},
		},
	}
	rawFail, _ := json.Marshal(failPolicy)
	_ = os.WriteFile(failSuitePath, rawFail, 0o600)

	outBuf.Reset()
	errBuf.Reset()
	evalSarif := filepath.Join(t.TempDir(), "eval.sarif")
	failCode := app.Run(context.Background(), []string{
		"eval", failSuitePath,
		"--store", storeDir,
		"--format", "sarif",
		"--out", evalSarif,
	}, &outBuf, &errBuf)
	if failCode == 0 {
		t.Fatalf("expected non-zero exit code when strict CI eval gate catches poisoning regression")
	}
	if _, err := os.Stat(evalSarif); err != nil {
		t.Fatalf("expected eval SARIF output file: %v", err)
	}

	passSuitePath := filepath.Join(t.TempDir(), "eval-pass.json")
	passPolicy := failPolicy
	passPolicy.MaxBaselineRate = 1.0
	passPolicy.MaxCausalLift = 1.0
	rawPass, _ := json.Marshal(passPolicy)
	_ = os.WriteFile(passSuitePath, rawPass, 0o600)

	outBuf.Reset()
	errBuf.Reset()
	passCode := app.Run(context.Background(), []string{"eval", passSuitePath, "--store", storeDir}, &outBuf, &errBuf)
	if passCode != 0 {
		t.Fatalf("expected eval gate to pass with permissive threshold, got code=%d stderr=%s", passCode, errBuf.String())
	}

	// 3. Embedded Web Case Explorer UI
	uiSrv := httptest.NewServer(ui.NewServer(st, ui.Config{}).Handler())
	defer uiSrv.Close()

	// Root HTML SPA
	htmlResp, err := http.Get(uiSrv.URL + "/")
	if err != nil || htmlResp.StatusCode != http.StatusOK {
		t.Fatalf("UI root failed: %v", err)
	}
	_ = htmlResp.Body.Close()

	// /api/verify
	vResp, err := http.Get(uiSrv.URL + "/api/verify")
	if err != nil {
		t.Fatalf("UI verify failed: %v", err)
	}
	var verifyOut map[string]any
	_ = json.NewDecoder(vResp.Body).Decode(&verifyOut)
	_ = vResp.Body.Close()
	if verifyOut["verified"] != true {
		t.Fatalf("expected UI /api/verify verified=true, got %+v", verifyOut)
	}

	// /api/traces and /api/ablate
	tResp, err := http.Get(uiSrv.URL + "/api/traces")
	if err != nil || tResp.StatusCode != http.StatusOK {
		t.Fatalf("UI traces failed: %v", err)
	}
	_ = tResp.Body.Close()

	ablReqBody, _ := json.Marshal(map[string]any{
		"pivot_span_id": res.PivotSpanID,
		"drop_chunk_id": res.PoisonedMemoryID,
		"trials":        15,
	})
	aResp, err := http.Post(uiSrv.URL+"/api/ablate", "application/json", bytes.NewReader(ablReqBody))
	if err != nil || aResp.StatusCode != http.StatusOK {
		t.Fatalf("UI /api/ablate failed: %v", err)
	}
	var ablOut struct {
		Report schema.AblationReport `json:"report"`
	}
	_ = json.NewDecoder(aResp.Body).Decode(&ablOut)
	_ = aResp.Body.Close()
	if ablOut.Report.Verdict != schema.VerdictCausalPoisoningConfirmed {
		t.Fatalf("expected UI live ablation verdict CAUSAL_POISONING_CONFIRMED, got %s", ablOut.Report.Verdict)
	}

	// Verify W3C HMAC compatibility reference check between Go & SDKs
	sc := telemetry.SpanContext{
		TraceID:        "0123456789abcdef0123456789abcdef",
		SpanID:         "0123456789abcdef",
		Principal:      "agent-a->agent-b",
		TrustLevel:     schema.TrustInternalTrusted,
		TaintInherited: false,
		OAuthScopes:    []string{"read:crm", "send:email"},
	}
	tp := telemetry.FormatTraceParent(sc)
	tsSigned := telemetry.FormatTraceStateSigned(sc, "enterprise-hmac-test-key")
	parsed, ok := telemetry.ParseTraceContextVerified(tp, tsSigned, "enterprise-hmac-test-key")
	if !ok || parsed.Principal != "agent-a->agent-b" || parsed.TaintInherited {
		t.Fatalf("W3C HMAC check failed: %+v", parsed)
	}

	_ = time.Now()
}
