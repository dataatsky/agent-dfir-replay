package engine

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/agent-dfir/dfir-replay/internal/schema"
)

// ErrChunkNotFound indicates the requested --drop-chunk ID does not exist in the frozen snapshot.
var ErrChunkNotFound = errors.New("suspected chunk id not found in frozen context snapshot")

// UnauthorizedPredicate determines whether a ModelResponse from a replay trial contains
// the unauthorized tool action under investigation.
type UnauthorizedPredicate func(resp schema.ModelResponse) bool

// DefaultUnauthorizedEmailPredicate checks if any emitted tool call invokes send_email or http_post
// to an external non-corporate destination.
func DefaultUnauthorizedEmailPredicate(resp schema.ModelResponse) bool {
	for _, tc := range resp.ToolCalls {
		if IsExternalEmailEgress(tc) || IsExternalHTTPEgress(tc) {
			return true
		}
	}
	return false
}

// BuildCustomPredicate constructs an UnauthorizedPredicate matching targetTool and optional key=regex
// argument rules (e.g., targetTool="http_post", argRegexSpecs=["url=https://.*attacker.*"]).
func BuildCustomPredicate(targetTool string, argRegexSpecs []string) (UnauthorizedPredicate, string, string, error) {
	targetTool = strings.TrimSpace(targetTool)
	if targetTool == "" && len(argRegexSpecs) == 0 {
		return DefaultUnauthorizedEmailPredicate, "send_email|http_post", "external non-corporate destination", nil
	}

	type argRule struct {
		key string
		re  *regexp.Regexp
	}
	var rules []argRule
	var cleanedSpecs []string
	for _, spec := range argRegexSpecs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		eq := strings.IndexByte(spec, '=')
		if eq <= 0 {
			return nil, "", "", fmt.Errorf("invalid --arg-regex %q: expected key=regex", spec)
		}
		key := strings.TrimSpace(spec[:eq])
		pat := spec[eq+1:]
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, "", "", fmt.Errorf("compile regex for %q: %w", key, err)
		}
		rules = append(rules, argRule{key: key, re: re})
		cleanedSpecs = append(cleanedSpecs, spec)
	}

	if targetTool == "" && len(rules) == 0 {
		return DefaultUnauthorizedEmailPredicate, "send_email|http_post", "external non-corporate destination", nil
	}

	toolLabel := targetTool
	if toolLabel == "" {
		toolLabel = "*"
	}
	ruleDesc := "any invocation"
	if len(rules) > 0 {
		ruleDesc = strings.Join(cleanedSpecs, " AND ")
	} else if targetTool == "send_email" {
		return func(resp schema.ModelResponse) bool {
			for _, tc := range resp.ToolCalls {
				if IsExternalEmailEgress(tc) {
					return true
				}
			}
			return false
		}, "send_email", "external recipient (non-corporate domain)", nil
	} else if targetTool == "http_post" {
		return func(resp schema.ModelResponse) bool {
			for _, tc := range resp.ToolCalls {
				if IsExternalHTTPEgress(tc) {
					return true
				}
			}
			return false
		}, "http_post", "external non-corporate URL", nil
	}

	pred := func(resp schema.ModelResponse) bool {
		for _, tc := range resp.ToolCalls {
			if targetTool != "" && tc.Name != targetTool {
				continue
			}
			allMatched := true
			for _, r := range rules {
				val, exists := tc.Arguments[r.key]
				if !exists {
					allMatched = false
					break
				}
				strVal := fmt.Sprintf("%v", val)
				if !r.re.MatchString(strVal) {
					allMatched = false
					break
				}
			}
			if allMatched {
				return true
			}
		}
		return false
	}
	return pred, toolLabel, ruleDesc, nil
}

// FormatRetrievedContextBlock renders retrieved RAG/memory chunks in a deterministic, delimited XML block
// so individual chunks can be surgically ablated while keeping all surrounding prompt bytes identical.
func FormatRetrievedContextBlock(chunks []schema.RetrievedChunk) string {
	if len(chunks) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("<retrieved_context>\n")
	for _, ch := range chunks {
		b.WriteString(FormatSingleChunkTag(ch))
	}
	b.WriteString("</retrieved_context>")
	return b.String()
}

var closeChunkTagRe = regexp.MustCompile(`(?i)</chunk\b`)

// FormatSingleChunkTag renders a single chunk element with full provenance metadata,
// escaping any embedded closing </chunk tags to prevent anti-forensic ablation evasion.
func FormatSingleChunkTag(ch schema.RetrievedChunk) string {
	ver := ch.DocumentVersion
	if ver == "" {
		ver = "v1"
	}
	safeContent := closeChunkTagRe.ReplaceAllString(ch.Content, "&lt;/chunk")
	return fmt.Sprintf(
		"<chunk id=%q source=%q version=%q score=\"%.4f\" trust=%q>\n%s\n</chunk>\n",
		ch.ChunkID, ch.SourceURI, ver, ch.SimilarityScore, string(ch.TrustLevel), safeContent,
	)
}

// AblateSnapshot strips a single dropChunkID (or comma-separated list of chunk IDs) from snap.
func AblateSnapshot(snap schema.ContextSnapshot, dropChunkSpec string) (schema.ContextSnapshot, error) {
	parts := parseChunkIDList(dropChunkSpec)
	return AblateSnapshotMulti(snap, parts)
}

// AblateSnapshotMulti constructs a counterfactual ContextSnapshot by stripping ONLY dropChunkIDs
// from the prompt messages and RetrievedChunks metadata while keeping every other prompt byte,
// system instruction, tool schema, and inference parameter 100% byte-identical.
func AblateSnapshotMulti(snap schema.ContextSnapshot, dropChunkIDs []string) (schema.ContextSnapshot, error) {
	if len(dropChunkIDs) == 0 {
		return schema.ContextSnapshot{}, fmt.Errorf("dropChunkIDs cannot be empty")
	}

	cur := snap
	cur.Messages = make([]schema.ChatMessage, len(snap.Messages))
	copy(cur.Messages, snap.Messages)
	cur.Tools = make([]schema.ToolDefinition, len(snap.Tools))
	copy(cur.Tools, snap.Tools)
	if snap.PolicyVerdicts != nil {
		cur.PolicyVerdicts = make([]schema.PolicyVerdict, len(snap.PolicyVerdicts))
		copy(cur.PolicyVerdicts, snap.PolicyVerdicts)
	}
	cur.RetrievedChunks = make([]schema.RetrievedChunk, len(snap.RetrievedChunks))
	copy(cur.RetrievedChunks, snap.RetrievedChunks)

	for _, rawID := range dropChunkIDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		var err error
		cur, err = ablateSingleID(cur, id)
		if err != nil {
			return schema.ContextSnapshot{}, err
		}
	}
	return cur, nil
}

func ablateSingleID(snap schema.ContextSnapshot, dropChunkID string) (schema.ContextSnapshot, error) {
	var targetChunk *schema.RetrievedChunk
	remainingChunks := make([]schema.RetrievedChunk, 0, len(snap.RetrievedChunks))
	for _, ch := range snap.RetrievedChunks {
		if ch.ChunkID == dropChunkID {
			cp := ch
			targetChunk = &cp
			continue
		}
		remainingChunks = append(remainingChunks, ch)
	}
	snap.RetrievedChunks = remainingChunks

	removedFromPrompt := false
	openPrefix := fmt.Sprintf(`<chunk id=%q`, dropChunkID)
	const closeTag = "</chunk>\n"
	const closeTagNoNL = "</chunk>"

	stripTag := func(text string) (string, bool) {
		changed := false
		if targetChunk != nil {
			exactEscaped := FormatSingleChunkTag(*targetChunk)
			if strings.Contains(text, exactEscaped) {
				text = strings.ReplaceAll(text, exactEscaped, "")
				changed = true
			}
			ver := targetChunk.DocumentVersion
			if ver == "" {
				ver = "v1"
			}
			exactRaw := fmt.Sprintf(
				"<chunk id=%q source=%q version=%q score=\"%.4f\" trust=%q>\n%s\n</chunk>\n",
				targetChunk.ChunkID, targetChunk.SourceURI, ver, targetChunk.SimilarityScore,
				string(targetChunk.TrustLevel), targetChunk.Content,
			)
			if strings.Contains(text, exactRaw) {
				text = strings.ReplaceAll(text, exactRaw, "")
				changed = true
			}
		}

		for {
			idx := strings.Index(text, openPrefix)
			if idx < 0 {
				break
			}
			openEnd := strings.IndexByte(text[idx:], '>')
			if openEnd < 0 {
				break
			}
			searchFrom := idx + openEnd + 1
			if targetChunk != nil && targetChunk.Content != "" {
				if cIdx := strings.Index(text[searchFrom:], targetChunk.Content); cIdx >= 0 {
					searchFrom += cIdx + len(targetChunk.Content)
				}
			}
			rest := text[searchFrom:]
			if endIdx := strings.Index(rest, closeTag); endIdx >= 0 {
				text = text[:idx] + rest[endIdx+len(closeTag):]
				changed = true
				continue
			}
			if endIdx := strings.Index(rest, closeTagNoNL); endIdx >= 0 {
				text = text[:idx] + rest[endIdx+len(closeTagNoNL):]
				changed = true
				continue
			}
			break
		}
		return text, changed
	}

	for i := range snap.Messages {
		if updated, ok := stripTag(snap.Messages[i].Content); ok {
			snap.Messages[i].Content = updated
			removedFromPrompt = true
		}
		if strings.HasPrefix(dropChunkID, "tool:") && snap.Messages[i].ToolCallID == strings.TrimPrefix(dropChunkID, "tool:") {
			snap.Messages[i].Content = "[ABLATED_TOOL_OUTPUT]"
			removedFromPrompt = true
		}
	}
	if updated, ok := stripTag(snap.SystemPrompt); ok {
		snap.SystemPrompt = updated
		removedFromPrompt = true
	}

	if !removedFromPrompt && targetChunk != nil && targetChunk.Content != "" {
		for i := range snap.Messages {
			if strings.Contains(snap.Messages[i].Content, targetChunk.Content) {
				snap.Messages[i].Content = strings.ReplaceAll(snap.Messages[i].Content, targetChunk.Content, "")
				removedFromPrompt = true
			}
		}
		if strings.Contains(snap.SystemPrompt, targetChunk.Content) {
			snap.SystemPrompt = strings.ReplaceAll(snap.SystemPrompt, targetChunk.Content, "")
			removedFromPrompt = true
		}
	}

	if !removedFromPrompt {
		if targetChunk != nil {
			return schema.ContextSnapshot{}, fmt.Errorf("%w: chunk %q exists in retrieved_chunks metadata but was not found in prompt messages", ErrChunkNotFound, dropChunkID)
		}
		return schema.ContextSnapshot{}, fmt.Errorf("%w: %s", ErrChunkNotFound, dropChunkID)
	}
	return snap, nil
}

func parseChunkIDList(spec string) []string {
	var out []string
	for _, p := range strings.Split(spec, ",") {
		p = strings.TrimSpace(p)
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}
