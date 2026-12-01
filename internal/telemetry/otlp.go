package telemetry

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/schema"
)

// OTLP ExportTraceServiceRequest JSON wire structures (OpenTelemetry Proto JSON mapping).
type otlpExportRequest struct {
	ResourceSpans []otlpResourceSpan `json:"resourceSpans"`
}

type otlpResourceSpan struct {
	Resource struct {
		Attributes []otlpKeyValue `json:"attributes"`
	} `json:"resource"`
	ScopeSpans []otlpScopeSpan `json:"scopeSpans"`
}

type otlpScopeSpan struct {
	Scope struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}

type otlpSpan struct {
	TraceID           string         `json:"traceId"`
	SpanID            string         `json:"spanId"`
	ParentSpanID      string         `json:"parentSpanId"`
	Name              string         `json:"name"`
	StartTimeUnixNano any            `json:"startTimeUnixNano"`
	EndTimeUnixNano   any            `json:"endTimeUnixNano"`
	Attributes        []otlpKeyValue `json:"attributes"`
	Status            struct {
		Code    any    `json:"code"`
		Message string `json:"message"`
	} `json:"status"`
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

type otlpAnyValue struct {
	StringValue *string        `json:"stringValue,omitempty"`
	BoolValue   *bool          `json:"boolValue,omitempty"`
	IntValue    any            `json:"intValue,omitempty"`
	DoubleValue *float64       `json:"doubleValue,omitempty"`
	ArrayValue  *otlpArrayVal  `json:"arrayValue,omitempty"`
	KvlistValue *otlpKvListVal `json:"kvlistValue,omitempty"`
}

type otlpArrayVal struct {
	Values []otlpAnyValue `json:"values"`
}

type otlpKvListVal struct {
	Values []otlpKeyValue `json:"values"`
}

// ParseTraceExport parses standard OpenTelemetry OTLP/JSON (`resourceSpans`), a JSON array
// of schema.Span (`[...]`), or newline-delimited JSON (NDJSON) spans/OTLP batches.
func ParseTraceExport(data []byte) ([]schema.Span, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}

	// Format 1: JSON array of schema.Span (`[...]`)
	if trimmed[0] == '[' {
		var spans []schema.Span
		if err := decodeJSONUseNumber(trimmed, &spans); err != nil {
			return nil, fmt.Errorf("decode span json array: %w", err)
		}
		return normalizeImportedSpans(spans), nil
	}

	// Format 2: Single JSON object — either OTLP ExportTraceServiceRequest or single schema.Span
	if trimmed[0] == '{' {
		spans, err := parseSingleJSONTraceObject(trimmed)
		if err == nil {
			return normalizeImportedSpans(spans), nil
		}
	}

	// Format 3: NDJSON stream (OTel Collector fileexporter / JSONL span stream)
	var all []schema.Span
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		chunk, err := parseSingleJSONTraceObject(line)
		if err != nil {
			return nil, fmt.Errorf("parse trace export line %d: %w", lineNo, err)
		}
		all = append(all, chunk...)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return normalizeImportedSpans(all), nil
}

func decodeJSONUseNumber(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	// Ensure no trailing JSON objects (so NDJSON falls through to line-by-line decoding).
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing data after json value")
	}
	return nil
}

func parseSingleJSONTraceObject(raw []byte) ([]schema.Span, error) {
	var probe map[string]json.RawMessage
	if err := decodeJSONUseNumber(raw, &probe); err != nil {
		return nil, err
	}

	if _, hasRS := probe["resourceSpans"]; hasRS {
		var req otlpExportRequest
		if err := decodeJSONUseNumber(raw, &req); err != nil {
			return nil, fmt.Errorf("decode otlp resourceSpans: %w", err)
		}
		return convertOTLPRequest(req), nil
	}

	if _, hasTraceID := probe["trace_id"]; hasTraceID {
		var sp schema.Span
		if err := decodeJSONUseNumber(raw, &sp); err != nil {
			return nil, err
		}
		return []schema.Span{sp}, nil
	}

	return nil, fmt.Errorf("unrecognized trace json object keys")
}

func convertOTLPRequest(req otlpExportRequest) []schema.Span {
	var out []schema.Span
	for _, rs := range req.ResourceSpans {
		resAttrs := decodeOTLPAttributes(rs.Resource.Attributes)
		for _, ss := range rs.ScopeSpans {
			for _, osp := range ss.Spans {
				attrs := make(map[string]any, len(resAttrs)+len(osp.Attributes)+1)
				for k, v := range resAttrs {
					attrs["resource."+k] = v
				}
				if ss.Scope.Name != "" {
					attrs["otel.scope.name"] = ss.Scope.Name
				}
				for k, v := range decodeOTLPAttributes(osp.Attributes) {
					attrs[k] = v
				}

				start := parseUnixNano(osp.StartTimeUnixNano)
				if start.IsZero() {
					start = time.Now().UTC()
				}
				end := parseUnixNano(osp.EndTimeUnixNano)
				if end.IsZero() {
					end = start
				}

				out = append(out, schema.Span{
					TraceID:      decodeOTLPID(osp.TraceID),
					SpanID:       decodeOTLPID(osp.SpanID),
					ParentSpanID: decodeOTLPID(osp.ParentSpanID),
					Name:         osp.Name,
					StartTime:    start,
					EndTime:      end,
					Status:       decodeOTLPStatus(osp.Status.Code, osp.Status.Message),
					Attributes:   attrs,
				})
			}
		}
	}
	return out
}

func decodeOTLPAttributes(kvs []otlpKeyValue) map[string]any {
	m := make(map[string]any, len(kvs))
	for _, kv := range kvs {
		m[kv.Key] = decodeOTLPAnyValue(kv.Value)
	}
	return m
}

func decodeOTLPAnyValue(v otlpAnyValue) any {
	switch {
	case v.StringValue != nil:
		return *v.StringValue
	case v.BoolValue != nil:
		return *v.BoolValue
	case v.DoubleValue != nil:
		return *v.DoubleValue
	case v.IntValue != nil:
		switch iv := v.IntValue.(type) {
		case json.Number:
			if parsed, err := iv.Int64(); err == nil {
				return parsed
			}
			return iv.String()
		case string:
			if parsed, err := strconv.ParseInt(iv, 10, 64); err == nil {
				return parsed
			}
			return iv
		case float64:
			return int64(iv)
		default:
			return iv
		}
	case v.ArrayValue != nil:
		arr := make([]any, len(v.ArrayValue.Values))
		allStrings := true
		strArr := make([]string, len(v.ArrayValue.Values))
		for i, elem := range v.ArrayValue.Values {
			decoded := decodeOTLPAnyValue(elem)
			arr[i] = decoded
			if s, ok := decoded.(string); ok {
				strArr[i] = s
			} else {
				allStrings = false
			}
		}
		if allStrings {
			return strArr
		}
		return arr
	case v.KvlistValue != nil:
		return decodeOTLPAttributes(v.KvlistValue.Values)
	default:
		return nil
	}
}

func parseUnixNano(raw any) time.Time {
	var ns int64
	switch v := raw.(type) {
	case json.Number:
		if parsed, err := v.Int64(); err == nil {
			ns = parsed
		} else if f, ferr := v.Float64(); ferr == nil {
			ns = int64(f)
		}
	case string:
		ns, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	case float64:
		ns = int64(v)
	case int64:
		ns = v
	}
	if ns <= 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
}

func decodeOTLPID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	if _, err := hex.DecodeString(id); err == nil {
		return strings.ToLower(id)
	}
	if raw, err := base64.StdEncoding.DecodeString(id); err == nil {
		return hex.EncodeToString(raw)
	}
	return id
}

func decodeOTLPStatus(code any, msg string) string {
	switch v := code.(type) {
	case string:
		if strings.Contains(strings.ToUpper(v), "ERROR") {
			if msg != "" {
				return "ERROR: " + msg
			}
			return "ERROR"
		}
	case json.Number:
		if n, err := v.Int64(); err == nil && n == 2 {
			if msg != "" {
				return "ERROR: " + msg
			}
			return "ERROR"
		}
	case float64:
		if int(v) == 2 {
			if msg != "" {
				return "ERROR: " + msg
			}
			return "ERROR"
		}
	}
	return "OK"
}

func normalizeImportedSpans(spans []schema.Span) []schema.Span {
	for i := range spans {
		if spans[i].Attributes == nil {
			spans[i].Attributes = map[string]any{}
		}
		if spans[i].Status == "" {
			spans[i].Status = "OK"
		}
		if spans[i].TrustLevel() == "" {
			spans[i].Attributes[schema.AttrDFIRTrustLevel] = string(schema.TrustInternalTrusted)
		}
	}
	return spans
}
