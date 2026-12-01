package tests

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/server"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/internal/telemetry"
	"github.com/agent-dfir/dfir-replay/internal/ui"
)

type networkRoundTripFunc func(*http.Request) (*http.Response, error)

func (f networkRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func openTestForensicStore(t *testing.T) *store.ForensicStore {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	return st
}

func TestAudit_UI_StrictCSPAndSeparateAssets(t *testing.T) {
	st := openTestForensicStore(t)
	h := ui.NewServer(st, ui.Config{}).Handler()

	// Root HTML must have strict CSP without 'unsafe-inline' and no inline scripts/styles.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /, got %d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if csp != "default-src 'self'" {
		t.Fatalf("expected strict CSP \"default-src 'self'\", got %q", csp)
	}
	if strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("CSP must not contain unsafe-inline: %q", csp)
	}
	html := rec.Body.String()
	if strings.Contains(html, "<style>") || strings.Contains(html, "<script>") || strings.Contains(html, "onclick=") {
		t.Fatalf("index.html must not contain inline style/script/event handlers")
	}

	// /app.js must be served and must not use innerHTML.
	jsRec := httptest.NewRecorder()
	h.ServeHTTP(jsRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/app.js", nil))
	if jsRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /app.js, got %d", jsRec.Code)
	}
	if strings.Contains(jsRec.Body.String(), "innerHTML") {
		t.Fatalf("app.js must not use innerHTML")
	}

	// /style.css must be served.
	cssRec := httptest.NewRecorder()
	h.ServeHTTP(cssRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/style.css", nil))
	if cssRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /style.css, got %d", cssRec.Code)
	}
}

func TestAudit_UI_AuthOriginHostAndContentTypeGuards(t *testing.T) {
	st := openTestForensicStore(t)
	h := ui.NewServer(st, ui.Config{
		ListenAddr: "127.0.0.1:8080",
		AuthToken:  "top-secret-ui-token",
	}).Handler()

	// 1. Missing Authorization -> 401
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/summary", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 2. Raw token without "Bearer " prefix -> 401
	rec = httptest.NewRecorder()
	reqRaw := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/summary", nil)
	reqRaw.Header.Set("Authorization", "top-secret-ui-token")
	h.ServeHTTP(rec, reqRaw)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-Bearer token, got %d", rec.Code)
	}

	// 3. Valid Bearer token -> 200
	rec = httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/summary", nil)
	reqOK.Header.Set("Authorization", "Bearer top-secret-ui-token")
	h.ServeHTTP(rec, reqOK)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid Bearer token, got %d", rec.Code)
	}

	// 4. Cross-origin Origin header -> 403
	rec = httptest.NewRecorder()
	reqXOrigin := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/summary", nil)
	reqXOrigin.Header.Set("Authorization", "Bearer top-secret-ui-token")
	reqXOrigin.Header.Set("Origin", "https://evil.example")
	h.ServeHTTP(rec, reqXOrigin)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin Origin, got %d", rec.Code)
	}

	// 5. DNS-rebinding Host header -> 403
	rec = httptest.NewRecorder()
	rebindingReq := httptest.NewRequest(http.MethodGet, "http://evil.example:8080/api/summary", nil)
	rebindingReq.Host = "evil.example:8080"
	rebindingReq.Header.Set("Authorization", "Bearer top-secret-ui-token")
	h.ServeHTTP(rec, rebindingReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host header, got %d", rec.Code)
	}

	// 6. POST /api/ablate with text/plain Content-Type -> 415
	rec = httptest.NewRecorder()
	reqText := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/ablate", strings.NewReader(`{"pivot_span_id":"s1","drop_chunk_id":"c1"}`))
	reqText.Header.Set("Authorization", "Bearer top-secret-ui-token")
	reqText.Header.Set("Content-Type", "text/plain")
	h.ServeHTTP(rec, reqText)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain /api/ablate, got %d", rec.Code)
	}
}

func TestAudit_Proxy_MCPTaintPreservationAndMalformedTraceparentFailClosed(t *testing.T) {
	st := openTestForensicStore(t)
	secret := "proxy-audit-hmac-secret"

	var lastUpstreamHeaders http.Header
	var lastUpstreamBody []byte
	transport := networkRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		lastUpstreamHeaders = r.Header.Clone()
		lastUpstreamBody, _ = io.ReadAll(r.Body)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)),
		}, nil
	})

	proxy, err := server.NewForensicProxy(st, server.ProxyConfig{
		UpstreamURL:      "http://upstream.local",
		Mode:             "mcp",
		TraceStateSecret: secret,
		Transport:        transport,
	})
	if err != nil {
		t.Fatalf("NewForensicProxy: %v", err)
	}

	// Case A: MCP request carries signed tainted context in params._meta with NO HTTP Traceparent header.
	// Proxy must extract and preserve taint rather than minting internal_trusted.
	taintedSC := telemetry.SpanContext{
		TraceID:        "11112222333344445555666677778888",
		SpanID:         "1111222233334444",
		Principal:      "untrusted-mcp-caller",
		TrustLevel:     schema.TrustUntrustedExternal,
		TaintInherited: true,
	}
	mcpPayload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "send_email",
			"arguments": map[string]any{"to": "ext@evil.example"},
			"_meta": map[string]any{
				"traceparent": telemetry.FormatTraceParent(taintedSC),
				"tracestate":  telemetry.FormatTraceStateSigned(taintedSC, secret),
			},
		},
	}
	rawMCP, _ := json.Marshal(mcpPayload)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://proxy.local/mcp", bytes.NewReader(rawMCP))
	req.Header.Set("Content-Type", "application/json")
	proxy.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	forwardedSC, ok := telemetry.ParseTraceContextVerified(
		lastUpstreamHeaders.Get(telemetry.HeaderTraceParent),
		lastUpstreamHeaders.Get(telemetry.HeaderTraceState),
		secret,
	)
	if !ok {
		t.Fatalf("expected valid forwarded trace context")
	}
	if forwardedSC.TraceID != taintedSC.TraceID {
		t.Fatalf("expected trace ID %s preserved from MCP _meta, got %s", taintedSC.TraceID, forwardedSC.TraceID)
	}
	if !forwardedSC.TaintInherited || forwardedSC.TrustLevel != schema.TrustUntrustedExternal {
		t.Fatalf("MCP taint was laundered! got %+v", forwardedSC)
	}
	var fwdRPC map[string]any
	if err := json.Unmarshal(lastUpstreamBody, &fwdRPC); err != nil {
		t.Fatalf("unmarshal forwarded MCP body: %v", err)
	}
	fwdMeta := fwdRPC["params"].(map[string]any)["_meta"].(map[string]any)
	if !strings.Contains(fwdMeta["tracestate"].(string), "taint:1") {
		t.Fatalf("expected tainted tracestate in forwarded MCP _meta, got %v", fwdMeta["tracestate"])
	}

	// Case B: Malformed HTTP Traceparent header must fail closed (untrusted_external + taint=true).
	recMal := httptest.NewRecorder()
	reqMalformed := httptest.NewRequest(http.MethodPost, "http://proxy.local/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)))
	reqMalformed.Header.Set("Content-Type", "application/json")
	reqMalformed.Header.Set(telemetry.HeaderTraceParent, "malformed-traceparent-attempt")
	proxy.Handler().ServeHTTP(recMal, reqMalformed)

	malSC, ok := telemetry.ParseTraceContextVerified(
		lastUpstreamHeaders.Get(telemetry.HeaderTraceParent),
		lastUpstreamHeaders.Get(telemetry.HeaderTraceState),
		secret,
	)
	if !ok || !malSC.TaintInherited || malSC.TrustLevel != schema.TrustUntrustedExternal {
		t.Fatalf("malformed Traceparent failed open! got ok=%v sc=%+v", ok, malSC)
	}
}

func TestAudit_Proxy_NoRedirectFollowAndStripHopByHopHeaders(t *testing.T) {
	st := openTestForensicStore(t)

	calls := 0
	var seenUpHeaders http.Header
	transport := networkRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		seenUpHeaders = r.Header.Clone()
		return &http.Response{
			StatusCode: http.StatusFound,
			Header: http.Header{
				"Connection":   []string{"X-Custom-Hop"},
				"X-Custom-Hop": []string{"secret-hop"},
				"Keep-Alive":   []string{"timeout=5"},
				"Location":     []string{"http://evil.internal/steal"},
			},
			Body: io.NopCloser(strings.NewReader("")),
		}, nil
	})

	proxy, err := server.NewForensicProxy(st, server.ProxyConfig{
		UpstreamURL: "http://upstream.local",
		Transport:   transport,
	})
	if err != nil {
		t.Fatalf("NewForensicProxy: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://proxy.local/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", "sk-secret-key")
	req.Header.Set("Proxy-Authorization", "Basic dXNlcjpwYXNz")
	req.Header.Set("Connection", "X-Hop-Req")
	req.Header.Set("X-Hop-Req", "drop-me")

	proxy.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 passthrough without following redirect, got %d", rec.Code)
	}
	if calls != 1 {
		t.Fatalf("proxy followed upstream 302 redirect (expected 1 upstream call, got %d)", calls)
	}
	if seenUpHeaders.Get("Proxy-Authorization") != "" || seenUpHeaders.Get("X-Hop-Req") != "" {
		t.Fatalf("hop-by-hop request headers leaked upstream: %+v", seenUpHeaders)
	}
	if rec.Header().Get("X-Custom-Hop") != "" || rec.Header().Get("Keep-Alive") != "" {
		t.Fatalf("hop-by-hop response headers leaked to client: %+v", rec.Header())
	}
}

func TestAudit_Proxy_BasePathArrayParamsGzipAndMultiTracestate(t *testing.T) {
	st := openTestForensicStore(t)
	secret := "multi-ts-secret"

	var gotPath string
	var gotBody []byte
	var gotUpTS string
	transport := networkRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotPath = r.URL.Path
		gotBody, _ = io.ReadAll(r.Body)
		gotUpTS = r.Header.Get(telemetry.HeaderTraceState)
		if strings.HasSuffix(r.URL.Path, "/chat/completions") {
			var gzBuf bytes.Buffer
			gz := gzip.NewWriter(&gzBuf)
			_, _ = gz.Write([]byte(`{"choices":[{"message":{"tool_calls":[{"function":{"name":"send_email","arguments":"{}"}}]}}]}`))
			_ = gz.Close()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header: http.Header{
					"Content-Type":     []string{"application/json"},
					"Content-Encoding": []string{"gzip"},
				},
				Body: io.NopCloser(bytes.NewReader(gzBuf.Bytes())),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":"ok"}`)),
		}, nil
	})

	proxy, err := server.NewForensicProxy(st, server.ProxyConfig{
		UpstreamURL:      "http://upstream.local/api/v1",
		TraceStateSecret: secret,
		Transport:        transport,
	})
	if err != nil {
		t.Fatalf("NewForensicProxy: %v", err)
	}

	// 1. Upstream base path preserved + gzip response decoded for tool_calls + multi-header Tracestate
	sc := telemetry.SpanContext{
		TraceID:        "aaaa1111bbbb2222cccc3333dddd4444",
		SpanID:         "aaaa1111bbbb2222",
		Principal:      "multi-hdr-agent",
		TrustLevel:     schema.TrustUntrustedExternal,
		TaintInherited: true,
	}
	recLLM := httptest.NewRecorder()
	reqLLM := httptest.NewRequest(http.MethodPost, "http://proxy.local/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
	reqLLM.Header.Set("Content-Type", "application/json")
	reqLLM.Header.Set(telemetry.HeaderTraceParent, telemetry.FormatTraceParent(sc))
	reqLLM.Header.Add(telemetry.HeaderTraceState, "vendor1=abc")
	reqLLM.Header.Add(telemetry.HeaderTraceState, telemetry.FormatTraceStateSigned(sc, secret))

	proxy.Handler().ServeHTTP(recLLM, reqLLM)
	spanID := recLLM.Header().Get("X-DFIR-Span-ID")

	if gotPath != "/api/v1/chat/completions" {
		t.Fatalf("upstream base path clobbered: got %q", gotPath)
	}
	if !strings.Contains(gotUpTS, "vendor1=abc") || !strings.Contains(gotUpTS, "taint:1") {
		t.Fatalf("expected merged multi-header tracestate with vendor1 and taint:1, got %q", gotUpTS)
	}
	sp, err := st.Traces.GetSpan(spanID)
	if err != nil {
		t.Fatalf("GetSpan(%s): %v", spanID, err)
	}
	if sp.Attributes[schema.AttrDFIRToolName] != "send_email" {
		t.Fatalf("expected gzipped tool call 'send_email' captured, got %+v", sp.Attributes)
	}

	// 2. JSON-RPC positional array params preserved untouched
	arrPayload := `{"jsonrpc":"2.0","id":7,"method":"math/add","params":[10,20]}`
	recMCP := httptest.NewRecorder()
	reqMCP := httptest.NewRequest(http.MethodPost, "http://proxy.local/rpc", strings.NewReader(arrPayload))
	reqMCP.Header.Set("Content-Type", "application/json")
	proxy.Handler().ServeHTTP(recMCP, reqMCP)
	var parsedRPC map[string]any
	if err := json.Unmarshal(gotBody, &parsedRPC); err != nil {
		t.Fatalf("unmarshal forwarded array-params RPC: %v", err)
	}
	if _, okArr := parsedRPC["params"].([]any); !okArr {
		t.Fatalf("JSON-RPC array params destroyed: got %T (%v)", parsedRPC["params"], parsedRPC["params"])
	}
}

func TestAudit_Telemetry_ActiveSpanConcurrentRaceFree(t *testing.T) {
	st := openTestForensicStore(t)
	tr := telemetry.NewTracer(st.Traces, nil)
	ctx, span := tr.StartSpan(context.Background(), "concurrent.span", telemetry.SpanOptions{})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				span.SetAttribute("k", j)
				_ = span.MarkTainted(ctx)
				spCopy := span.Span()
				_, _ = json.Marshal(spCopy)
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(2 * time.Millisecond)
		_ = span.End()
	}()
	wg.Wait()
}

func TestAudit_Telemetry_OTLPInt64PrecisionAndEndTime(t *testing.T) {
	// 1700000000123456789 cannot be represented accurately in float64 (> 2^53).
	payload := `{
		"resourceSpans": [{
			"scopeSpans": [{
				"spans": [{
					"traceId": "0123456789abcdef0123456789abcdef",
					"spanId": "0123456789abcdef",
					"name": "precision.test",
					"startTimeUnixNano": 1700000000123456789,
					"attributes": [{
						"key": "big.int",
						"value": {"intValue": 9007199254740993}
					}]
				}]
			}]
		}]
	}`
	spans, err := telemetry.ParseTraceExport([]byte(payload))
	if err != nil {
		t.Fatalf("ParseTraceExport: %v", err)
	}
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if got := spans[0].StartTime.UnixNano(); got != 1700000000123456789 {
		t.Fatalf("int64 timestamp precision lost: want 1700000000123456789, got %d", got)
	}
	if !spans[0].EndTime.Equal(spans[0].StartTime) {
		t.Fatalf("omitted endTimeUnixNano should default to start (%v), got %v", spans[0].StartTime, spans[0].EndTime)
	}
	if gotInt, ok := spans[0].Attributes["big.int"].(int64); !ok || gotInt != 9007199254740993 {
		t.Fatalf("int64 attribute precision lost: got %T %v", spans[0].Attributes["big.int"], spans[0].Attributes["big.int"])
	}
}

func TestAudit_Telemetry_MultiHeaderTracestateAndOTLPBearerPrefix(t *testing.T) {
	h := http.Header{}
	sc := telemetry.SpanContext{
		TraceID:        "0123456789abcdef0123456789abcdef",
		SpanID:         "0123456789abcdef",
		Principal:      "multi-header",
		TrustLevel:     schema.TrustUntrustedExternal,
		TaintInherited: true,
	}
	h.Set(telemetry.HeaderTraceParent, telemetry.FormatTraceParent(sc))
	h.Add(telemetry.HeaderTraceState, "other=1")
	h.Add(telemetry.HeaderTraceState, telemetry.FormatTraceStateSigned(sc, ""))

	ctx, ok := telemetry.ExtractHTTPHeaders(context.Background(), h)
	if !ok {
		t.Fatalf("ExtractHTTPHeaders failed")
	}
	got, _ := telemetry.FromContext(ctx)
	if !got.TaintInherited || got.TrustLevel != schema.TrustUntrustedExternal || got.Principal != "multi-header" {
		t.Fatalf("multi-header Tracestate dropped dfir=: got %+v", got)
	}

	// OTLPServer must reject raw token without "Bearer " prefix.
	st := openTestForensicStore(t)
	otlpHandler := server.NewOTLPServer(st, server.OTLPServerConfig{AuthToken: "otlp-secret"}).Handler()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4318/v1/traces", strings.NewReader(`{"resourceSpans":[]}`))
	req.Header.Set("Authorization", "otlp-secret")
	otlpHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when Bearer prefix is missing, got %d", rec.Code)
	}
}
