package telemetry

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/agent-dfir/dfir-replay/internal/schema"
)

const (
	HeaderTraceParent = "Traceparent"
	HeaderTraceState  = "Tracestate"
)

// FormatTraceParent encodes sc into a W3C Trace Context v00 traceparent string
// ("00-<32-hex-trace-id>-<16-hex-span-id>-01"), left-padding shorter IDs with zeros.
func FormatTraceParent(sc SpanContext) string {
	tid := normalizeHexLen(sc.TraceID, 32)
	sid := normalizeHexLen(sc.SpanID, 16)
	return fmt.Sprintf("00-%s-%s-01", tid, sid)
}

// FormatTraceState encodes DFIR taint, trust level, principal, and OAuth scopes into a W3C tracestate vendor entry.
// If DFIR_TRACESTATE_SECRET is set in the environment, an HMAC-SHA256 tag (`mac:<hex>`) is appended.
func FormatTraceState(sc SpanContext) string {
	return FormatTraceStateSigned(sc, os.Getenv("DFIR_TRACESTATE_SECRET"))
}

// FormatTraceStateSigned encodes DFIR metadata into W3C tracestate and signs it with HMAC-SHA256 when secret != "".
func FormatTraceStateSigned(sc SpanContext, secret string) string {
	taintVal := "0"
	if sc.TaintInherited {
		taintVal = "1"
	}
	trust := string(sc.TrustLevel)
	if trust == "" {
		trust = string(schema.TrustInternalTrusted)
	}
	pHex := hex.EncodeToString([]byte(sc.Principal))
	sHex := hex.EncodeToString([]byte(strings.Join(sc.OAuthScopes, ",")))
	body := fmt.Sprintf("taint:%s;trust:%s;p:%s;s:%s", taintVal, trust, pHex, sHex)
	if secret != "" {
		tp := FormatTraceParent(sc)
		macHex := computeTraceStateMAC(tp, body, secret)
		return "dfir=" + body + ";mac:" + macHex
	}
	return "dfir=" + body
}

// ParseTraceContext parses W3C traceparent and tracestate strings into a SpanContext,
// verifying HMAC-SHA256 if DFIR_TRACESTATE_SECRET is set in the environment.
func ParseTraceContext(traceParent, traceState string) (SpanContext, bool) {
	return ParseTraceContextVerified(traceParent, traceState, os.Getenv("DFIR_TRACESTATE_SECRET"))
}

// ParseTraceContextVerified parses W3C traceparent and tracestate. When secret != "",
// any missing or invalid HMAC-SHA256 `mac` tag fails closed: taint is forced to true,
// trust is downgraded to untrusted_external, and unverified principal/scopes are discarded.
func ParseTraceContextVerified(traceParent, traceState, secret string) (SpanContext, bool) {
	tpTrim := strings.TrimSpace(traceParent)
	parts := strings.Split(tpTrim, "-")
	if len(parts) != 4 || len(parts[0]) != 2 || len(parts[1]) != 32 || len(parts[2]) != 16 || len(parts[3]) != 2 {
		return SpanContext{}, false
	}
	if !isValidHex(parts[0]) || strings.EqualFold(parts[0], "ff") || !isValidHex(parts[3]) {
		return SpanContext{}, false
	}
	if !isValidHexNonZero(parts[1]) || !isValidHexNonZero(parts[2]) {
		return SpanContext{}, false
	}

	sc := SpanContext{
		TraceID:    strings.ToLower(parts[1]),
		SpanID:     strings.ToLower(parts[2]),
		TrustLevel: schema.TrustInternalTrusted,
	}

	var dfirVal string
	for _, vendorEntry := range strings.Split(traceState, ",") {
		vendorEntry = strings.TrimSpace(vendorEntry)
		if strings.HasPrefix(vendorEntry, "dfir=") {
			dfirVal = strings.TrimPrefix(vendorEntry, "dfir=")
			break
		}
	}

	if secret != "" {
		body, gotMAC := splitBodyAndMAC(dfirVal)
		expectedMAC := computeTraceStateMAC(tpTrim, body, secret)
		if gotMAC == "" || !hmac.Equal([]byte(strings.ToLower(gotMAC)), []byte(expectedMAC)) {
			// Fail closed on unauthenticated or forged tracestate!
			sc.TrustLevel = schema.TrustUntrustedExternal
			sc.TaintInherited = true
			return sc, true
		}
		dfirVal = body
	}

	if dfirVal == "" {
		return sc, true
	}

	for _, pair := range strings.Split(dfirVal, ";") {
		kv := strings.SplitN(pair, ":", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "taint":
			sc.TaintInherited = (kv[1] == "1" || strings.EqualFold(kv[1], "true"))
		case "trust":
			sc.TrustLevel = schema.TrustLevel(kv[1])
		case "p":
			if b, err := hex.DecodeString(kv[1]); err == nil {
				sc.Principal = string(b)
			}
		case "s":
			if b, err := hex.DecodeString(kv[1]); err == nil && len(b) > 0 {
				sc.OAuthScopes = strings.Split(string(b), ",")
			}
		}
	}
	return sc, true
}

func splitBodyAndMAC(dfirVal string) (string, string) {
	idx := strings.LastIndex(dfirVal, ";mac:")
	if idx < 0 {
		return dfirVal, ""
	}
	return dfirVal[:idx], dfirVal[idx+len(";mac:"):]
}

func computeTraceStateMAC(traceParent, body, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(traceParent + "|" + body))
	return hex.EncodeToString(mac.Sum(nil))[:32] // 128-bit truncated HMAC fits comfortably inside W3C tracestate limits
}

// InjectHTTPHeaders writes W3C traceparent and dfir tracestate headers from ctx into h.
func InjectHTTPHeaders(ctx context.Context, h http.Header) bool {
	sc, ok := FromContext(ctx)
	if !ok || h == nil {
		return false
	}
	h.Set(HeaderTraceParent, FormatTraceParent(sc))
	h.Set(HeaderTraceState, FormatTraceState(sc))
	return true
}

// ExtractHTTPHeaders extracts W3C traceparent and dfir tracestate from h and embeds SpanContext into ctx.
func ExtractHTTPHeaders(ctx context.Context, h http.Header) (context.Context, bool) {
	if h == nil {
		return ctx, false
	}
	tp := h.Get(HeaderTraceParent)
	ts := strings.Join(h.Values(HeaderTraceState), ",")
	sc, ok := ParseTraceContext(tp, ts)
	if !ok {
		return ctx, false
	}
	return WithSpanContext(ctx, sc), true
}

// MergeTraceState prepends dfirEntry to any existing non-dfir W3C tracestate vendor entries.
func MergeTraceState(existing, dfirEntry string) string {
	var parts []string
	if strings.TrimSpace(dfirEntry) != "" {
		parts = append(parts, strings.TrimSpace(dfirEntry))
	}
	for _, entry := range strings.Split(existing, ",") {
		e := strings.TrimSpace(entry)
		if e == "" || strings.HasPrefix(e, "dfir=") {
			continue
		}
		parts = append(parts, e)
	}
	return strings.Join(parts, ",")
}

// InjectMCPMeta writes W3C traceparent + tracestate into an MCP JSON-RPC params._meta map.
func InjectMCPMeta(ctx context.Context, meta map[string]any) map[string]any {
	sc, ok := FromContext(ctx)
	if !ok {
		return meta
	}
	if meta == nil {
		meta = make(map[string]any)
	}
	meta["traceparent"] = FormatTraceParent(sc)
	meta["tracestate"] = FormatTraceState(sc)
	return meta
}

// ExtractMCPMeta reads W3C traceparent + tracestate from an MCP JSON-RPC params._meta map.
func ExtractMCPMeta(ctx context.Context, meta map[string]any) (context.Context, bool) {
	if meta == nil {
		return ctx, false
	}
	tp, _ := meta["traceparent"].(string)
	ts, _ := meta["tracestate"].(string)
	sc, ok := ParseTraceContext(tp, ts)
	if !ok {
		return ctx, false
	}
	return WithSpanContext(ctx, sc), true
}

func normalizeHexLen(id string, targetLen int) string {
	clean := strings.Builder{}
	for _, r := range strings.ToLower(id) {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			clean.WriteRune(r)
		}
	}
	s := clean.String()
	if len(s) > targetLen {
		return s[len(s)-targetLen:]
	}
	if len(s) < targetLen {
		return strings.Repeat("0", targetLen-len(s)) + s
	}
	return s
}

func isValidHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

func isValidHexNonZero(s string) bool {
	if !isValidHex(s) {
		return false
	}
	for _, r := range s {
		if r != '0' {
			return true
		}
	}
	return false
}
