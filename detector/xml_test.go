package detector_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/detector"
)

func TestXMLDetection(t *testing.T) {
	det := &detector.XMLDetector{}
	assertMatched(t, det, "&lt;a&gt;&amp;", 0.8)
	assertMatched(t, det, "&#39;", 0.65)
}

func TestXMLDetectionPenalty(t *testing.T) {
	det := &detector.XMLDetector{}
	pure := assertMatched(t, det, "&lt;a&gt;&amp;", 0.8)
	mixed := assertMatched(t, det, "&nbsp;&amp;", 0.4)
	if mixed.Confidence >= pure.Confidence {
		t.Errorf("HTML-only entity should lower XML confidence: %.2f vs %.2f",
			mixed.Confidence, pure.Confidence)
	}
	if !hasEvidence(mixed, "not valid XML") {
		t.Errorf("xml: evidence = %v, want invalid-entity note", mixed.Evidence)
	}
	// "&nbsp;" alone stays unchanged under XML rules, so no candidate.
	assertNotMatched(t, det, "&nbsp;")
}
