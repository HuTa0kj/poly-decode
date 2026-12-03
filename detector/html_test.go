package detector_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/detector"
)

func TestHTMLDetection(t *testing.T) {
	det := &detector.HTMLDetector{}
	d := assertMatched(t, det, "&lt;b&gt;&amp;", 0.9)
	if !hasEvidence(d, "&lt;") {
		t.Errorf("html: evidence = %v, want entity fragments", d.Evidence)
	}
	assertMatched(t, det, "&#39;", 0.7)
	assertMatched(t, det, "&amp;", 0.7)
}

func TestHTMLDetectionNegative(t *testing.T) {
	det := &detector.HTMLDetector{}
	// Entity-like fragments that decode to nothing are not candidates.
	assertNotMatched(t, det, "AT&T")
	assertNotMatched(t, det, "R&D;")
	assertNotMatched(t, det, "plain text")
}
