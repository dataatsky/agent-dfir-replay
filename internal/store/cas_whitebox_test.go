package store

import (
	"testing"
)

func TestWhitebox_CanonicalJSONAndHexDigestGuard(t *testing.T) {
	// Key ordering must produce identical canonical JSON and SHA-256 regardless of Go map iteration order.
	m1 := map[string]any{"z": 1, "a": map[string]any{"d": "x", "b": true}, "m": []int{3, 2, 1}}
	m2 := map[string]any{"a": map[string]any{"b": true, "d": "x"}, "m": []int{3, 2, 1}, "z": 1}

	b1, h1, err := CanonicalJSON(m1)
	if err != nil {
		t.Fatalf("CanonicalJSON(m1): %v", err)
	}
	b2, h2, err := CanonicalJSON(m2)
	if err != nil {
		t.Fatalf("CanonicalJSON(m2): %v", err)
	}
	if string(b1) != string(b2) || h1 != h2 {
		t.Fatalf("canonical mismatch: %s (%s) vs %s (%s)", b1, h1, b2, h2)
	}

	// Path-traversal and malformed digest inputs must be rejected by isValidHexDigest.
	invalid := []string{
		"",
		"short",
		"../../../etc/hosts",
		"AAAAAAAA11111111", // uppercase rejected after callers lowercase
		"0123456789abcdefg",
		string(make([]byte, 65)),
	}
	for _, s := range invalid {
		if isValidHexDigest(s) {
			t.Fatalf("expected isValidHexDigest(%q) == false", s)
		}
	}
	if !isValidHexDigest("0123456789abcdef") {
		t.Fatalf("expected 16-char lowercase hex prefix to be valid")
	}

	// Deterministic WAL hash chain computation
	wh1 := computeWALEntryHash(1, "mem_1", "INSERT", "2026-11-30T00:00:00Z", "t1", "s1", "p1", "uri", "v1", "untrusted_external", "csha", "", genesisWALHash)
	wh2 := computeWALEntryHash(1, "mem_1", "INSERT", "2026-11-30T00:00:00Z", "t1", "s1", "p1", "uri", "v1", "untrusted_external", "csha", "", genesisWALHash)
	if wh1 != wh2 || len(wh1) != 64 {
		t.Fatalf("unexpected WAL hash: %q vs %q", wh1, wh2)
	}
}
