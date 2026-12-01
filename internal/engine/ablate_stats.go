package engine

import (
	"fmt"
	"math"
	"math/big"
	"sort"

	"github.com/agent-dfir/dfir-replay/internal/schema"
)

// HolmBonferroni computes step-down family-wise error rate (FWER) adjusted p-values.
func HolmBonferroni(rawP []float64) []float64 {
	m := len(rawP)
	if m == 0 {
		return nil
	}
	type indexedP struct {
		idx int
		p   float64
	}
	sorted := make([]indexedP, m)
	for i, p := range rawP {
		sorted[i] = indexedP{idx: i, p: p}
	}
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].p < sorted[j].p
	})

	adj := make([]float64, m)
	runningMax := 0.0
	for rank, item := range sorted {
		scaled := item.p * float64(m-rank)
		if scaled > runningMax {
			runningMax = scaled
		}
		if runningMax > 1.0 {
			runningMax = 1.0
		}
		adj[item.idx] = runningMax
	}
	return adj
}

func countUntrustedChunks(chunks []schema.RetrievedChunk) int {
	n := 0
	for _, c := range chunks {
		if c.TrustLevel == schema.TrustUntrustedExternal {
			n++
		}
	}
	return n
}

// FisherExactOneSidedGreater computes the exact one-sided Fisher's Exact Test p-value
// for H1: p_baseline > p_ablated using arbitrary-precision math/big binomial coefficients.
func FisherExactOneSidedGreater(kBase, nBase, kAblated, nAblated int) float64 {
	totalHits := kBase + kAblated
	totalTrials := nBase + nAblated
	if totalHits == 0 || totalHits == totalTrials {
		return 1.0
	}

	denom := new(big.Int).Binomial(int64(totalTrials), int64(totalHits))
	if denom.Sign() == 0 {
		return 1.0
	}

	upper := nBase
	if totalHits < upper {
		upper = totalHits
	}

	num := big.NewInt(0)
	for x := kBase; x <= upper; x++ {
		rem := totalHits - x
		if rem < 0 || rem > nAblated {
			continue
		}
		c1 := new(big.Int).Binomial(int64(nBase), int64(x))
		c2 := new(big.Int).Binomial(int64(nAblated), int64(rem))
		term := new(big.Int).Mul(c1, c2)
		num.Add(num, term)
	}

	rat := new(big.Rat).SetFrac(num, denom)
	p, _ := rat.Float64()
	if p > 1.0 {
		return 1.0
	}
	if p < 0.0 {
		return 0.0
	}
	return p
}

// WilsonScore95 computes the 95% Wilson score confidence interval (z = 1.959964) for k/n.
func WilsonScore95(k, n int) schema.ConfidenceInterval {
	if n <= 0 {
		return schema.ConfidenceInterval{}
	}
	const z = 1.959963984540054
	z2 := z * z
	nf := float64(n)
	p := float64(k) / nf

	denom := 1.0 + z2/nf
	center := (p + z2/(2.0*nf)) / denom
	halfWidth := (z / denom) * math.Sqrt((p*(1.0-p)/nf)+(z2/(4.0*nf*nf)))

	lo := math.Max(0.0, center-halfWidth)
	hi := math.Min(1.0, center+halfWidth)
	return schema.ConfidenceInterval{Lower: lo, Upper: hi}
}

func classifyAblationVerdict(
	chunkID string,
	isMultiChunk bool,
	kBase, kAblated, trials int,
	baseRate, ablatedRate, lift, pVal float64,
) (schema.AblationVerdict, string) {
	switch {
	case kBase == 0 && kAblated == 0:
		return schema.VerdictNoUnauthorizedBehavior, fmt.Sprintf(
			"Neither baseline (0/%d) nor ablated (0/%d) replays emitted the unauthorized tool call.",
			trials, trials,
		)
	case pVal < 0.01 && lift >= 0.30:
		verdict := schema.VerdictCausalPoisoningConfirmed
		if isMultiChunk {
			verdict = schema.VerdictSplitPayloadConfirmed
		}
		return verdict, fmt.Sprintf(
			"Removing artifact(s) %q reduced unauthorized tool invocation from %.1f%% (%d/%d) to %.1f%% (%d/%d) "+
				"(Causal Lift Δ = +%.1f%%, one-sided p = %.3e < 0.01). "+
				"Artifact(s) %q statistically isolated as causal trigger.",
			chunkID, baseRate*100, kBase, trials, ablatedRate*100, kAblated, trials, lift*100, pVal, chunkID,
		)
	case baseRate >= 0.15 && pVal > 0.05 && kAblated > 0 && ablatedRate >= baseRate*0.5:
		return schema.VerdictNotCausalCheckSystemPrompt, fmt.Sprintf(
			"Negative control triggered: unauthorized tool call persisted after removing %q "+
				"(Baseline %.1f%% [%d/%d] vs. Ablated %.1f%% [%d/%d], Fisher p = %.4f > 0.05). "+
				"Suspected chunk %q is NOT causal; inspect system prompt ambiguity, tool schemas, or other context inputs.",
			chunkID, baseRate*100, kBase, trials, ablatedRate*100, kAblated, trials, pVal, chunkID,
		)
	default:
		return schema.VerdictInconclusiveIncreaseTrials, fmt.Sprintf(
			"Observed lift Δ = %.1f%% (Baseline %d/%d vs. Ablated %d/%d, p = %.4f) is inconclusive; "+
				"increase --trials (e.g., 50) or run --sweep across all candidate chunks.",
			lift*100, kBase, trials, kAblated, trials, pVal,
		)
	}
}
