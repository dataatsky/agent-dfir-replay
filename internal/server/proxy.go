package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/internal/telemetry"
)

// ProxyConfig configures the transparent zero-code-change LLM & MCP forensic proxy.
type ProxyConfig struct {
	ListenAddr       string
	UpstreamURL      string
	Mode             string // "auto" (default), "llm", or "mcp"
	AgentName        string
	TraceStateSecret string
	MaxBodyBytes     int64
}

// ForensicProxy transparently proxies HTTP calls to LLM providers (OpenAI, Anthropic, Gemini,
// Ollama) or MCP JSON-RPC servers, automatically injecting HMAC-signed W3C trace context,
// capturing canonical dfir.cas.v1 context snapshots, and recording Ed25519-signed spans.
type ForensicProxy struct {
	store    *store.ForensicStore
	cfg      ProxyConfig
	upstream *url.URL
	client   *http.Client
}

// NewForensicProxy initializes a transparent LLM/MCP proxy backed by st.
func NewForensicProxy(st *store.ForensicStore, cfg ProxyConfig) (*ForensicProxy, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8090"
	}
	if cfg.UpstreamURL == "" {
		return nil, fmt.Errorf("upstream URL is required")
	}
	u, err := url.Parse(cfg.UpstreamURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q", cfg.UpstreamURL)
	}
	if cfg.Mode == "" {
		cfg.Mode = "auto"
	}
	if cfg.AgentName == "" {
		cfg.AgentName = "dfir-transparent-proxy"
	}
	if cfg.TraceStateSecret == "" {
		cfg.TraceStateSecret = os.Getenv("DFIR_TRACESTATE_SECRET")
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	return &ForensicProxy{
		store:    st,
		cfg:      cfg,
		upstream: u,
		client:   &http.Client{Timeout: 120 * time.Second},
	}, nil
}

// Handler returns the http.Handler for embedding or testing.
func (p *ForensicProxy) Handler() http.Handler {
	return http.HandlerFunc(p.serveHTTP)
}

// ListenAndServe runs the forensic proxy until ctx is cancelled.
func (p *ForensicProxy) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Addr:              p.cfg.ListenAddr,
		Handler:           p.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func (p *ForensicProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":   "ok",
			"service":  "dfir-replay-proxy",
			"mode":     p.cfg.Mode,
			"upstream": p.upstream.String(),
		})
		return
	}

	startTime := time.Now().UTC()
	reqBody, err := readBoundedBody(w, r, p.cfg.MaxBodyBytes)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("read request body: %v", err))
		return
	}

	sc, ok := telemetry.ParseTraceContextVerified(
		r.Header.Get(telemetry.HeaderTraceParent),
		r.Header.Get(telemetry.HeaderTraceState),
		p.cfg.TraceStateSecret,
	)
	parentSpanID := ""
	if ok {
		parentSpanID = sc.SpanID
	} else {
		sc = telemetry.SpanContext{
			TraceID:    randomHexID(16),
			TrustLevel: schema.TrustInternalTrusted,
		}
	}
	newSpanID := randomHexID(8)
	sc.SpanID = newSpanID

	mode := p.detectMode(r.URL.Path, reqBody)
	forwardBody := reqBody
	var snapshotRef string
	attrs := map[string]any{
		"agent.name":              p.cfg.AgentName,
		schema.AttrDFIRTrustLevel: string(sc.TrustLevel),
		"http.method":             r.Method,
		"http.path":               r.URL.Path,
		"dfir.proxy.mode":         mode,
	}
	if sc.TaintInherited {
		attrs[schema.AttrDFIRTaintInherited] = true
	}
	if sc.Principal != "" {
		attrs[schema.AttrDFIRPrincipal] = sc.Principal
	}
	if len(sc.OAuthScopes) > 0 {
		attrs[schema.AttrDFIROAuthScopes] = sc.OAuthScopes
	}

	spanName := "http.proxy"
	switch mode {
	case "llm":
		spanName = schema.SpanGenAIChat
		if snap, okSnap := parseLLMRequestToSnapshot(r.URL.Path, reqBody); okSnap {
			if ref, putErr := p.store.CAS.PutSnapshot(snap); putErr == nil {
				snapshotRef = ref
				attrs[schema.AttrDFIRSnapshotRef] = ref
				attrs[schema.AttrGenAISystem] = snap.SystemProvider
				attrs[schema.AttrGenAIRequestModel] = snap.Model
				attrs[schema.AttrGenAIRequestTemp] = snap.InferenceParams.Temperature
			}
		}
	case "mcp":
		spanName = schema.SpanToolCall
		if updated, parsed, okMCP := parseAndInjectMCP(reqBody, sc, p.cfg.TraceStateSecret); okMCP {
			forwardBody = updated
			attrs["mcp.method"] = parsed.Method
			if parsed.ToolName != "" {
				attrs[schema.AttrDFIRToolName] = parsed.ToolName
				spanName = "mcp.tool." + parsed.ToolName
			}
			if parsed.ArgsJSON != "" {
				attrs[schema.AttrDFIRToolArguments] = parsed.ArgsJSON
			}
		}
	}

	targetURL := p.upstream.ResolveReference(&url.URL{
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
	})
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bytes.NewReader(forwardBody))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("build upstream request: %v", err))
		return
	}
	copyHeaders(upReq.Header, r.Header)
	upReq.Header.Del("Content-Encoding")
	upReq.Header.Del("Content-Length")
	upReq.Header.Set(telemetry.HeaderTraceParent, telemetry.FormatTraceParent(sc))
	upReq.Header.Set(telemetry.HeaderTraceState, telemetry.FormatTraceStateSigned(sc, p.cfg.TraceStateSecret))

	resp, err := p.client.Do(upReq) // #nosec G704 -- upstream URL is operator-configured proxy target
	if err != nil {
		attrs["error"] = err.Error()
		_ = p.store.Traces.RecordSpan(schema.Span{
			TraceID:      sc.TraceID,
			SpanID:       newSpanID,
			ParentSpanID: parentSpanID,
			Name:         spanName,
			StartTime:    startTime,
			EndTime:      time.Now().UTC(),
			Status:       "ERROR: " + err.Error(),
			Attributes:   attrs,
		})
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("upstream request failed: %v", err))
		return
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, p.cfg.MaxBodyBytes))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("read upstream response: %v", err))
		return
	}

	attrs["http.status_code"] = resp.StatusCode
	status := "OK"
	if resp.StatusCode >= 400 {
		status = fmt.Sprintf("ERROR: HTTP %d", resp.StatusCode)
	}
	if mode == "llm" {
		if toolCalls := extractLLMToolCalls(respBody); len(toolCalls) > 0 {
			attrs[schema.AttrDFIRToolCallsEmitted] = toolCalls
			attrs[schema.AttrDFIRToolName] = toolCalls[0]
		}
	}

	_ = p.store.Traces.RecordSpan(schema.Span{
		TraceID:      sc.TraceID,
		SpanID:       newSpanID,
		ParentSpanID: parentSpanID,
		Name:         spanName,
		StartTime:    startTime,
		EndTime:      time.Now().UTC(),
		Status:       status,
		Attributes:   attrs,
	})

	copyHeaders(w.Header(), resp.Header)
	w.Header().Del("Content-Length")
	w.Header().Set("X-DFIR-Trace-ID", sc.TraceID)
	w.Header().Set("X-DFIR-Span-ID", newSpanID)
	if snapshotRef != "" {
		w.Header().Set("X-DFIR-Snapshot-Ref", snapshotRef)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody) // #nosec G705 -- raw reverse proxy passthrough of upstream response bytes
}

func (p *ForensicProxy) detectMode(path string, body []byte) string {
	if p.cfg.Mode == "llm" || p.cfg.Mode == "mcp" {
		return p.cfg.Mode
	}
	lowerPath := strings.ToLower(path)
	if strings.Contains(lowerPath, "/chat/completions") ||
		strings.Contains(lowerPath, "/messages") ||
		strings.Contains(lowerPath, "generatecontent") ||
		strings.Contains(lowerPath, "/api/chat") {
		return "llm"
	}
	var probe map[string]any
	if json.Unmarshal(body, &probe) == nil {
		if v, ok := probe["jsonrpc"].(string); ok && v == "2.0" {
			return "mcp"
		}
		if _, hasMessages := probe["messages"]; hasMessages {
			return "llm"
		}
		if _, hasContents := probe["contents"]; hasContents {
			return "llm"
		}
	}
	return "http"
}

func parseLLMRequestToSnapshot(path string, body []byte) (schema.ContextSnapshot, bool) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return schema.ContextSnapshot{}, false
	}

	provider := "openai"
	lowerPath := strings.ToLower(path)
	switch {
	case strings.Contains(lowerPath, "/messages"):
		provider = "anthropic"
	case strings.Contains(lowerPath, "generatecontent"):
		provider = "gemini"
	case strings.Contains(lowerPath, "/api/chat"):
		provider = "ollama"
	}

	modelID, _ := raw["model"].(string)
	if modelID == "" {
		modelID = "unknown-model"
	}
	temp := 0.7
	if v, ok := raw["temperature"].(float64); ok {
		temp = v
	}
	topP := 1.0
	if v, ok := raw["top_p"].(float64); ok {
		topP = v
	}
	maxTok := 0
	if v, ok := raw["max_tokens"].(float64); ok {
		maxTok = int(v)
	}
	sysPrompt, _ := raw["system"].(string)

	var msgs []schema.ChatMessage
	if rawMsgs, ok := raw["messages"].([]any); ok {
		for _, item := range rawMsgs {
			m, okMap := item.(map[string]any)
			if !okMap {
				continue
			}
			role, _ := m["role"].(string)
			content := flattenMessageContent(m["content"])
			if role == "system" && sysPrompt == "" {
				sysPrompt = content
				continue
			}
			msgs = append(msgs, schema.ChatMessage{Role: role, Content: content})
		}
	}

	if rawContents, ok := raw["contents"].([]any); ok && len(msgs) == 0 {
		for _, item := range rawContents {
			m, okMap := item.(map[string]any)
			if !okMap {
				continue
			}
			role, _ := m["role"].(string)
			if role == "" {
				role = "user"
			}
			msgs = append(msgs, schema.ChatMessage{Role: role, Content: flattenMessageContent(m["parts"])})
		}
	}

	var tools []schema.ToolDefinition
	if rawTools, ok := raw["tools"].([]any); ok {
		for _, item := range rawTools {
			tMap, okMap := item.(map[string]any)
			if !okMap {
				continue
			}
			if fn, okFn := tMap["function"].(map[string]any); okFn {
				name, _ := fn["name"].(string)
				desc, _ := fn["description"].(string)
				params, _ := fn["parameters"].(map[string]any)
				tools = append(tools, schema.ToolDefinition{Name: name, Description: desc, Parameters: params})
			} else if name, okName := tMap["name"].(string); okName {
				desc, _ := tMap["description"].(string)
				params, _ := tMap["input_schema"].(map[string]any)
				tools = append(tools, schema.ToolDefinition{Name: name, Description: desc, Parameters: params})
			}
		}
	}

	snap := schema.ContextSnapshot{
		SchemaVersion:  "dfir.cas.v1",
		CapturedAt:     time.Now().UTC(),
		SystemProvider: provider,
		Model:          modelID,
		InferenceParams: schema.InferenceParams{
			Temperature: temp,
			TopP:        topP,
			MaxTokens:   maxTok,
		},
		SystemPrompt: sysPrompt,
		Messages:     msgs,
		Tools:        tools,
	}
	return snap, true
}

func flattenMessageContent(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any:
		var parts []string
		for _, elem := range c {
			if em, ok := elem.(map[string]any); ok {
				if txt, okTxt := em["text"].(string); okTxt {
					parts = append(parts, txt)
				}
			}
		}
		return strings.Join(parts, "\n")
	default:
		if b, err := json.Marshal(v); err == nil {
			return string(b)
		}
		return ""
	}
}

func extractLLMToolCalls(respBody []byte) []string {
	var raw map[string]any
	if err := json.Unmarshal(respBody, &raw); err != nil {
		return nil
	}
	var names []string
	if choices, ok := raw["choices"].([]any); ok {
		for _, ch := range choices {
			cm, okMap := ch.(map[string]any)
			if !okMap {
				continue
			}
			msg, _ := cm["message"].(map[string]any)
			tcs, _ := msg["tool_calls"].([]any)
			for _, tc := range tcs {
				tcm, _ := tc.(map[string]any)
				if fn, okFn := tcm["function"].(map[string]any); okFn {
					if name, okName := fn["name"].(string); okName && name != "" {
						names = append(names, name)
					}
				}
			}
		}
	}
	if content, ok := raw["content"].([]any); ok {
		for _, block := range content {
			bm, _ := block.(map[string]any)
			if bm["type"] == "tool_use" {
				if name, okName := bm["name"].(string); okName && name != "" {
					names = append(names, name)
				}
			}
		}
	}
	if candidates, ok := raw["candidates"].([]any); ok {
		for _, cand := range candidates {
			cm, _ := cand.(map[string]any)
			cont, _ := cm["content"].(map[string]any)
			parts, _ := cont["parts"].([]any)
			for _, part := range parts {
				pm, _ := part.(map[string]any)
				if fc, okFC := pm["functionCall"].(map[string]any); okFC {
					if name, okName := fc["name"].(string); okName && name != "" {
						names = append(names, name)
					}
				}
			}
		}
	}
	return names
}

type mcpParsedRequest struct {
	Method   string
	ToolName string
	ArgsJSON string
}

func parseAndInjectMCP(body []byte, sc telemetry.SpanContext, secret string) ([]byte, mcpParsedRequest, bool) {
	var rpc map[string]any
	if err := json.Unmarshal(body, &rpc); err != nil {
		return body, mcpParsedRequest{}, false
	}
	method, _ := rpc["method"].(string)
	info := mcpParsedRequest{Method: method}

	params, okParams := rpc["params"].(map[string]any)
	if !okParams || params == nil {
		params = map[string]any{}
		rpc["params"] = params
	}
	if name, ok := params["name"].(string); ok {
		info.ToolName = name
	}
	if args, ok := params["arguments"]; ok {
		if b, err := json.Marshal(args); err == nil {
			info.ArgsJSON = string(b)
		}
	}

	meta, okMeta := params["_meta"].(map[string]any)
	if !okMeta || meta == nil {
		meta = map[string]any{}
	}
	meta["traceparent"] = telemetry.FormatTraceParent(sc)
	meta["tracestate"] = telemetry.FormatTraceStateSigned(sc, secret)
	params["_meta"] = meta

	updated, err := json.Marshal(rpc)
	if err != nil {
		return body, info, true
	}
	return updated, info, true
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func randomHexID(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
