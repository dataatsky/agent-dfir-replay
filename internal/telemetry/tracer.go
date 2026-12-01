// Package telemetry provides an OpenTelemetry-compatible GenAI + DFIR tracer
// that propagates trace_id, parent_span_id, delegation principals, and taint state
// across multi-agent boundaries via Go's context.Context.
package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/schema"
)

// SpanSink persists finished OpenTelemetry spans to a backing store (e.g., SQLite TraceDB).
type SpanSink interface {
	RecordSpan(span schema.Span) error
}

type spanContextKey struct{}

// SpanContext carries live trace correlation, delegation chain, and taint state across calls.
type SpanContext struct {
	TraceID        string
	SpanID         string
	Principal      string
	TrustLevel     schema.TrustLevel
	TaintInherited bool
	OAuthScopes    []string
}

// WithSpanContext embeds a SpanContext into a Go context.Context.
func WithSpanContext(ctx context.Context, sc SpanContext) context.Context {
	return context.WithValue(ctx, spanContextKey{}, sc)
}

// FromContext retrieves the active SpanContext from ctx, if present.
func FromContext(ctx context.Context) (SpanContext, bool) {
	sc, ok := ctx.Value(spanContextKey{}).(SpanContext)
	return sc, ok
}

// Clock allows deterministic timestamp control in time-shifted DFIR scenarios (e.g., Day 1 vs Day 14).
type Clock func() time.Time

// Tracer creates and records OpenTelemetry GenAI + DFIR spans.
type Tracer struct {
	mu    sync.Mutex
	sink  SpanSink
	clock Clock
}

// NewTracer constructs a Tracer backed by sink. If clock is nil, time.Now().UTC is used.
func NewTracer(sink SpanSink, clock Clock) *Tracer {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Tracer{
		sink:  sink,
		clock: clock,
	}
}

// SetClock updates the tracer clock (used in lab simulations to advance from Day 1 to Day 14).
func (t *Tracer) SetClock(clock Clock) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clock = clock
}

func (t *Tracer) now() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.clock().UTC()
}

// SpanOptions configures initial DFIR attributes when starting a span.
type SpanOptions struct {
	ExplicitTraceID string
	ExplicitSpanID  string
	TrustLevel      schema.TrustLevel
	Principal       string // Appended or set as dfir.delegation.principal
	TaintInherited  *bool  // If nil, inherits parent's taint or sets true if TrustLevel == untrusted_external
	OAuthScopes     []string
	Attributes      map[string]any
}

// ActiveSpan wraps an in-flight span until End() is called.
type ActiveSpan struct {
	tracer *Tracer
	span   schema.Span
	ended  bool
	mu     sync.Mutex
}

// StartSpan begins a new child (or root) span and returns the updated context and ActiveSpan handle.
func (t *Tracer) StartSpan(ctx context.Context, name string, opts SpanOptions) (context.Context, *ActiveSpan) {
	parent, hasParent := FromContext(ctx)

	traceID := opts.ExplicitTraceID
	if traceID == "" {
		if hasParent && parent.TraceID != "" {
			traceID = parent.TraceID
		} else {
			traceID = NewTraceID()
		}
	}

	spanID := opts.ExplicitSpanID
	if spanID == "" {
		spanID = NewSpanID()
	}

	parentSpanID := ""
	if hasParent {
		parentSpanID = parent.SpanID
	}

	trustLevel := opts.TrustLevel
	if trustLevel == "" {
		if hasParent && parent.TrustLevel != "" {
			trustLevel = parent.TrustLevel
		} else {
			trustLevel = schema.TrustInternalTrusted
		}
	}

	var taintInherited bool
	if opts.TaintInherited != nil {
		taintInherited = *opts.TaintInherited
	} else {
		taintInherited = (trustLevel == schema.TrustUntrustedExternal) || (hasParent && parent.TaintInherited)
	}

	principal := opts.Principal
	if principal == "" && hasParent {
		principal = parent.Principal
	}

	scopes := opts.OAuthScopes
	if len(scopes) == 0 && hasParent && len(parent.OAuthScopes) > 0 {
		scopes = append([]string(nil), parent.OAuthScopes...)
	}

	attrs := make(map[string]any)
	for k, v := range opts.Attributes {
		attrs[k] = v
	}
	attrs[schema.AttrDFIRTrustLevel] = string(trustLevel)
	attrs[schema.AttrDFIRTaintInherited] = taintInherited
	if principal != "" {
		attrs[schema.AttrDFIRPrincipal] = principal
	}
	if len(scopes) > 0 {
		attrs[schema.AttrDFIROAuthScopes] = scopes
	}

	sp := schema.Span{
		TraceID:      traceID,
		SpanID:       spanID,
		ParentSpanID: parentSpanID,
		Name:         name,
		StartTime:    t.now(),
		Status:       "OK",
		Attributes:   attrs,
	}

	nextCtx := WithSpanContext(ctx, SpanContext{
		TraceID:        traceID,
		SpanID:         spanID,
		Principal:      principal,
		TrustLevel:     trustLevel,
		TaintInherited: taintInherited,
		OAuthScopes:    scopes,
	})

	return nextCtx, &ActiveSpan{
		tracer: t,
		span:   sp,
	}
}

// TraceID returns the span's trace_id.
func (a *ActiveSpan) TraceID() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.span.TraceID
}

// SpanID returns the span's span_id.
func (a *ActiveSpan) SpanID() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.span.SpanID
}

// SetAttribute sets or updates a single attribute on the active span.
// Calls after End() are ignored to prevent data races on flushed span snapshots.
func (a *ActiveSpan) SetAttribute(key string, value any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ended {
		return
	}
	if a.span.Attributes == nil {
		a.span.Attributes = make(map[string]any)
	}
	a.span.Attributes[key] = value
}

// MarkTainted marks dfir.taint.inherited = true on the active span and returns an updated context.
func (a *ActiveSpan) MarkTainted(ctx context.Context) context.Context {
	a.mu.Lock()
	if !a.ended {
		if a.span.Attributes == nil {
			a.span.Attributes = make(map[string]any)
		}
		a.span.Attributes[schema.AttrDFIRTaintInherited] = true
	}
	sc := SpanContext{
		TraceID:        a.span.TraceID,
		SpanID:         a.span.SpanID,
		Principal:      a.span.Principal(),
		TrustLevel:     a.span.TrustLevel(),
		TaintInherited: true,
		OAuthScopes:    append([]string(nil), a.span.OAuthScopes()...),
	}
	a.mu.Unlock()
	return WithSpanContext(ctx, sc)
}

// SetStatus sets the OpenTelemetry span status ("OK" or "ERROR: ...").
func (a *ActiveSpan) SetStatus(status string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ended {
		return
	}
	a.span.Status = status
}

// End finalizes EndTime and flushes the span to the configured SpanSink.
func (a *ActiveSpan) End() error {
	a.mu.Lock()
	if a.ended {
		a.mu.Unlock()
		return nil
	}
	a.ended = true
	a.span.EndTime = a.tracer.now()
	snapshot := cloneSpan(a.span)
	a.mu.Unlock()

	if a.tracer.sink != nil {
		if err := a.tracer.sink.RecordSpan(snapshot); err != nil {
			return fmt.Errorf("record span %s (%s): %w", snapshot.SpanID, snapshot.Name, err)
		}
	}
	return nil
}

// Span returns a deep-cloned copy of the current Span struct safe for concurrent reads.
func (a *ActiveSpan) Span() schema.Span {
	a.mu.Lock()
	defer a.mu.Unlock()
	return cloneSpan(a.span)
}

func cloneSpan(sp schema.Span) schema.Span {
	out := sp
	if sp.Attributes != nil {
		cloned := make(map[string]any, len(sp.Attributes))
		for k, v := range sp.Attributes {
			cloned[k] = cloneAttrValue(v)
		}
		out.Attributes = cloned
	}
	return out
}

func cloneAttrValue(v any) any {
	switch tv := v.(type) {
	case []string:
		return append([]string(nil), tv...)
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = cloneAttrValue(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, item := range tv {
			out[k] = cloneAttrValue(item)
		}
		return out
	default:
		return v
	}
}

// AppendPrincipal formats a delegation hop onto an existing principal string.
func AppendPrincipal(existing, nextActor string) string {
	if existing == "" {
		return nextActor
	}
	return existing + " -> " + nextActor
}

// NewTraceID generates a 16-byte (32-hex-char) W3C/OpenTelemetry trace ID.
func NewTraceID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewSpanID generates an 8-byte (16-hex-char) W3C/OpenTelemetry span ID.
func NewSpanID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
