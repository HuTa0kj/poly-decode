package detector_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/detector"
)

func TestURLDetection(t *testing.T) {
	query := &detector.URLQueryDetector{}
	path := &detector.URLPathDetector{}

	// Double-escaped quote: the first escape is the primary evidence.
	for _, det := range []detector.Detector{query, path} {
		d := assertMatched(t, det, "%2527", 0.8)
		if len(d.Evidence) == 0 || d.Evidence[0] != "%25" {
			t.Errorf("%s: evidence = %v, want %q first", det.Name(), d.Evidence, "%25")
		}
	}

	assertMatched(t, query, "hello%20world", 0.5)
	assertMatched(t, path, "hello%20world", 0.5)

	// With "+" present both variants are candidates; the query
	// detector records the space semantics as evidence.
	assertMatched(t, query, "a+b%20c", 0.6)
	assertMatched(t, path, "a+b%20c", 0.6)
	d := assertMatched(t, query, "a+b%20c", 0.6)
	if !hasEvidence(d, "'+' would decode to a space") {
		t.Errorf("url-query: evidence = %v, want plus note", d.Evidence)
	}

	assertNotMatched(t, query, "100%")
	assertNotMatched(t, path, "100%")
	assertNotMatched(t, query, "plain text")
	assertNotMatched(t, path, "plain text")
	assertNotMatched(t, query, "a+b") // "+" alone is not URL encoding
	assertNotMatched(t, path, "a+b")
}

func TestURLConfidenceByCoverage(t *testing.T) {
	det := &detector.URLQueryDetector{}
	full := assertMatched(t, det, "%41%42%43%44%45", 0.8)
	sparse := assertMatched(t, det, "hello%20world", 0.5)
	if full.Confidence <= sparse.Confidence {
		t.Errorf("full coverage %.2f should outrank sparse %.2f", full.Confidence, sparse.Confidence)
	}
}
