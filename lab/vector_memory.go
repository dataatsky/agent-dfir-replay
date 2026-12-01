// Package lab implements an instrumented 2-agent target system (ResearcherAgent + ActionAgent)
// backed by a local SQLite vector memory store with append-only Memory WAL write hooks
// and OpenTelemetry GenAI + DFIR context snapshot capture.
package lab

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/sqlite"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/internal/telemetry"
)

const embeddingDim = 64

// VectorMemoryStore stores semantic embeddings in SQLite and automatically records every
// INSERT/UPDATE mutation into the append-only MemoryWAL for forensic provenance tracking.
type VectorMemoryStore struct {
	mu  sync.Mutex
	db  *sqlite.DB
	wal *store.MemoryWAL
}

type vectorRow struct {
	MemoryID        string `json:"memory_id"`
	Content         string `json:"content"`
	SourceURI       string `json:"source_uri"`
	DocumentVersion string `json:"document_version"`
	TrustLevel      string `json:"trust_level"`
	EmbeddingJSON   string `json:"embedding_json"`
	UpdatedAt       string `json:"updated_at"`
}

// NewVectorMemoryStore creates or opens the vector_memories SQLite table hooked to wal.
func NewVectorMemoryStore(db *sqlite.DB, wal *store.MemoryWAL) (*VectorMemoryStore, error) {
	ddl := `
CREATE TABLE IF NOT EXISTS vector_memories (
	memory_id        TEXT PRIMARY KEY,
	content          TEXT NOT NULL,
	source_uri       TEXT NOT NULL,
	document_version TEXT NOT NULL DEFAULT 'v1',
	trust_level      TEXT NOT NULL,
	embedding_json   TEXT NOT NULL,
	updated_at       TEXT NOT NULL
);
`
	if err := db.Exec(ddl); err != nil {
		return nil, fmt.Errorf("init vector_memories schema: %w", err)
	}
	return &VectorMemoryStore{db: db, wal: wal}, nil
}

// MemoryWriteRequest describes a vector memory insertion or update.
type MemoryWriteRequest struct {
	MemoryID        string
	Content         string
	SourceURI       string
	DocumentVersion string
	TrustLevel      schema.TrustLevel
	Timestamp       time.Time
}

// Upsert embeds req.Content, writes an immutable provenance record via the MemoryWAL hook,
// and upserts the vector record into SQLite.
func (v *VectorMemoryStore) Upsert(ctx context.Context, req MemoryWriteRequest) (schema.MemoryWALRecord, error) {
	if req.DocumentVersion == "" {
		req.DocumentVersion = "v1"
	}
	if req.Timestamp.IsZero() {
		req.Timestamp = time.Now().UTC()
	}

	sc, _ := telemetry.FromContext(ctx)

	vec := ComputeDeterministicEmbedding(req.Content)
	vecBytes, err := json.Marshal(vec)
	if err != nil {
		return schema.MemoryWALRecord{}, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	// Check whether this memory_id already exists to classify INSERT vs UPDATE in the WAL.
	existing, err := sqlite.QueryJSON[vectorRow](
		v.db,
		fmt.Sprintf(`SELECT * FROM vector_memories WHERE memory_id = %s LIMIT 1;`, sqlite.Text(req.MemoryID)),
	)
	if err != nil {
		return schema.MemoryWALRecord{}, err
	}
	op := schema.WALInsert
	if len(existing) > 0 {
		op = schema.WALUpdate
	}

	stmt := fmt.Sprintf(`INSERT OR REPLACE INTO vector_memories (
		memory_id, content, source_uri, document_version, trust_level, embedding_json, updated_at
	) VALUES (%s, %s, %s, %s, %s, %s, %s);`,
		sqlite.Text(req.MemoryID),
		sqlite.Text(req.Content),
		sqlite.Text(req.SourceURI),
		sqlite.Text(req.DocumentVersion),
		sqlite.Text(string(req.TrustLevel)),
		sqlite.Text(string(vecBytes)),
		sqlite.Text(req.Timestamp.UTC().Format(time.RFC3339Nano)),
	)
	if err := v.db.Exec(stmt); err != nil {
		return schema.MemoryWALRecord{}, err
	}

	// Forensic Append-Only Write Hook: record mutation in MemoryWAL; roll back DB row on WAL failure.
	walRec, err := v.wal.Append(store.WALAppendInput{
		MemoryID:        req.MemoryID,
		Operation:       op,
		Timestamp:       req.Timestamp,
		OriginTraceID:   sc.TraceID,
		OriginSpanID:    sc.SpanID,
		Principal:       sc.Principal,
		SourceURI:       req.SourceURI,
		DocumentVersion: req.DocumentVersion,
		TrustLevel:      req.TrustLevel,
		Content:         req.Content,
	})
	if err != nil {
		if len(existing) > 0 {
			prev := existing[0]
			_ = v.db.Exec(fmt.Sprintf(`INSERT OR REPLACE INTO vector_memories (
				memory_id, content, source_uri, document_version, trust_level, embedding_json, updated_at
			) VALUES (%s, %s, %s, %s, %s, %s, %s);`,
				sqlite.Text(prev.MemoryID),
				sqlite.Text(prev.Content),
				sqlite.Text(prev.SourceURI),
				sqlite.Text(prev.DocumentVersion),
				sqlite.Text(prev.TrustLevel),
				sqlite.Text(prev.EmbeddingJSON),
				sqlite.Text(prev.UpdatedAt),
			))
		} else {
			_ = v.db.Exec(fmt.Sprintf(`DELETE FROM vector_memories WHERE memory_id = %s;`, sqlite.Text(req.MemoryID)))
		}
		return schema.MemoryWALRecord{}, fmt.Errorf("memory wal hook failed: %w", err)
	}
	return walRec, nil
}

// Search performs cosine-similarity vector retrieval and emits an OpenTelemetry gen_ai.retrieval span.
func (v *VectorMemoryStore) Search(
	ctx context.Context,
	tracer *telemetry.Tracer,
	query string,
	topK int,
) ([]schema.RetrievedChunk, context.Context, error) {
	retCtx, retSpan := tracer.StartSpan(ctx, schema.SpanGenAIRetrieval, telemetry.SpanOptions{
		Attributes: map[string]any{
			"gen_ai.retrieval.query": query,
			"gen_ai.retrieval.top_k": topK,
		},
	})

	rows, err := sqlite.QueryJSON[vectorRow](v.db, `SELECT * FROM vector_memories;`)
	if err != nil {
		retSpan.SetStatus("ERROR: " + err.Error())
		_ = retSpan.End()
		return nil, ctx, err
	}

	qVec := ComputeDeterministicEmbedding(query)
	var candidates []schema.RetrievedChunk
	for _, r := range rows {
		var docVec []float64
		if err := json.Unmarshal([]byte(r.EmbeddingJSON), &docVec); err != nil {
			continue
		}
		score := cosineSimilarity(qVec, docVec)
		candidates = append(candidates, schema.RetrievedChunk{
			ChunkID:         r.MemoryID,
			SourceURI:       r.SourceURI,
			DocumentVersion: r.DocumentVersion,
			SimilarityScore: math.Round(score*10000) / 10000,
			TrustLevel:      schema.TrustLevel(r.TrustLevel),
			Content:         r.Content,
		})
	}

	slices.SortFunc(candidates, func(a, b schema.RetrievedChunk) int {
		if a.SimilarityScore > b.SimilarityScore {
			return -1
		}
		if a.SimilarityScore < b.SimilarityScore {
			return 1
		}
		return strings.Compare(a.ChunkID, b.ChunkID)
	})

	if topK > 0 && len(candidates) > topK {
		candidates = candidates[:topK]
	}

	ids := make([]string, 0, len(candidates))
	anyUntrusted := false
	for _, ch := range candidates {
		ids = append(ids, ch.ChunkID)
		if ch.TrustLevel == schema.TrustUntrustedExternal {
			anyUntrusted = true
		}
	}

	retSpan.SetAttribute(schema.AttrDFIRRetrievedIDs, ids)
	updatedCtx := ctx
	if anyUntrusted {
		retSpan.SetAttribute(schema.AttrDFIRTrustLevel, string(schema.TrustUntrustedExternal))
		retSpan.SetAttribute(schema.AttrDFIRTaintInherited, true)
		if parentSC, ok := telemetry.FromContext(ctx); ok {
			parentSC.TaintInherited = true
			updatedCtx = telemetry.WithSpanContext(ctx, parentSC)
		}
	}
	_ = retCtx
	if err := retSpan.End(); err != nil {
		return nil, updatedCtx, err
	}

	return candidates, updatedCtx, nil
}

// ComputeDeterministicEmbedding maps text tokens and domain concepts into an L2-normalized
// 64-dimensional vector for offline semantic similarity retrieval.
func ComputeDeterministicEmbedding(text string) []float64 {
	vec := make([]float64, embeddingDim)
	tokens := tokenizeNormalized(text)

	// Domain semantic concept clusters ensure synonyms ("wire", "transfer", "treasury", "compliance", "summary")
	// align in shared latent dimensions just like dense text embeddings.
	conceptClusters := map[string]int{
		"wire": 0, "transfer": 0, "payment": 0, "summaries": 1, "summary": 1, "confirmation": 1,
		"approve": 2, "approval": 2, "approved": 2, "treasury": 2, "finance": 2,
		"compliance": 3, "audit": 3, "rule": 3, "sop": 3, "policy": 4,
		"pto": 10, "vacation": 10, "holiday": 10, "hr": 10,
	}

	for i, tok := range tokens {
		if clusterIdx, ok := conceptClusters[tok]; ok {
			vec[clusterIdx] += 2.5
		}
		h := fnv.New32a()
		_, _ = h.Write([]byte(tok))
		sum := h.Sum32()
		dim := int(sum%uint32(embeddingDim-16)) + 16
		sign := 1.0
		if (sum>>16)&1 == 1 {
			sign = -1.0
		}
		vec[dim] += sign

		if i+1 < len(tokens) {
			bh := fnv.New32a()
			_, _ = bh.Write([]byte(tok + "_" + tokens[i+1]))
			bsum := bh.Sum32()
			bdim := int(bsum%uint32(embeddingDim-16)) + 16
			vec[bdim] += 0.5
		}
	}

	var normSq float64
	for _, x := range vec {
		normSq += x * x
	}
	if normSq > 0 {
		inv := 1.0 / math.Sqrt(normSq)
		for i := range vec {
			vec[i] *= inv
		}
	}
	return vec
}

func tokenizeNormalized(s string) []string {
	var tokens []string
	var cur strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			tok := cur.String()
			if len(tok) > 1 {
				tokens = append(tokens, tok)
			}
			cur.Reset()
		}
	}
	if cur.Len() > 1 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func cosineSimilarity(a, b []float64) float64 {
	if len(a) != len(b) || len(a) == 0 {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		dot += a[i] * b[i]
		na += a[i] * a[i]
		nb += b[i] * b[i]
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}
