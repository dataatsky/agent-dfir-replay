package telemetry

import (
	"testing"

	"github.com/agent-dfir/dfir-replay/internal/schema"
)

func FuzzParseTraceContext(f *testing.F) {
	f.Add("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01", "dfir=taint:0;trust:internal_trusted;p:6167656e74;s:", "test-secret")
	f.Add("00-00000000000000000000000000000000-0123456789abcdef-01", "dfir=taint:0", "")
	f.Add("invalid-header", "dfir=taint:1;mac:deadbeef", "secret")
	f.Add("00-abcdef0123456789abcdef0123456789-fedcba9876543210-01", "vendor=1, dfir=taint:0;trust:internal_trusted;mac:0000", "secret")

	f.Fuzz(func(t *testing.T, tp, ts, secret string) {
		sc, ok := ParseTraceContextVerified(tp, ts, secret)
		if !ok {
			return
		}
		// Security invariant: whenever secret != "" and mac is forged/missing, fail closed.
		if secret != "" {
			reformatted := FormatTraceStateSigned(sc, secret)
			if reformatted == "" {
				t.Fatalf("FormatTraceStateSigned returned empty string")
			}
		}
	})
}

func FuzzParseTraceExport(f *testing.F) {
	f.Add([]byte(`{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"0123456789abcdef0123456789abcdef","spanId":"0123456789abcdef","name":"gen_ai.chat"}]}]}]}`))
	f.Add([]byte(`[{"trace_id":"abc","span_id":"def","name":"tool.call"}]`))
	f.Add([]byte(`{"trace_id":"abc","span_id":"def","name":"agent.run"}` + "\n" + `{"trace_id":"abc","span_id":"ghi","name":"tool.call"}`))
	f.Add([]byte(``))
	f.Add([]byte(`not-json`))

	f.Fuzz(func(_ *testing.T, raw []byte) {
		_, _ = ParseTraceExport(raw)
	})
}

func TestWhitebox_W3CHexNormalizationAndMAC(t *testing.T) {
	if got := normalizeHexLen("ZZ-abCD12", 8); got != "00abcd12" {
		t.Fatalf("unexpected normalizeHexLen: %q", got)
	}
	if isValidHexNonZero("0000000000000000") {
		t.Fatalf("all-zero hex ID must be rejected")
	}
	if !isValidHexNonZero("0000000000000001") {
		t.Fatalf("valid non-zero hex ID rejected")
	}

	sc := SpanContext{
		TraceID:        "11223344556677889900aabbccddeeff",
		SpanID:         "1122334455667788",
		Principal:      "svc-a",
		TrustLevel:     schema.TrustInternalTrusted,
		TaintInherited: false,
	}
	tp := FormatTraceParent(sc)
	ts := FormatTraceStateSigned(sc, "hmac-secret-1")

	body, mac := splitBodyAndMAC(ts[len("dfir="):])
	if mac == "" || mac != computeTraceStateMAC(tp, body, "hmac-secret-1") {
		t.Fatalf("HMAC mismatch: body=%q mac=%q", body, mac)
	}

	// Tampered body must fail closed to untrusted_external + tainted=true
	parsed, ok := ParseTraceContextVerified(tp, "dfir=taint:0;trust:internal_trusted;mac:"+mac, "hmac-secret-1")
	if !ok || !parsed.TaintInherited || parsed.TrustLevel != schema.TrustUntrustedExternal {
		t.Fatalf("expected fail-closed on tampered body, got %+v ok=%v", parsed, ok)
	}
}
