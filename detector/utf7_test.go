package detector_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/detector"
)

func TestUTF7Detection(t *testing.T) {
	det := &detector.UTF7Detector{}
	// The classic UTF-7 XSS wrapper: two shift sequences.
	d := assertMatched(t, det, "+ADw-script+AD4-", 0.55)
	if !hasEvidence(d, "+ADw-") {
		t.Errorf("utf7: evidence = %v, want fragments", d.Evidence)
	}
	// Three or more sequences plus non-ASCII output score higher.
	assertMatched(t, det, "+AGE-+AEE-+AEI-", 0.7)
}

func TestUTF7DetectionNegative(t *testing.T) {
	det := &detector.UTF7Detector{}
	// A lone potential sequence is too ambiguous in plain text.
	assertNotMatched(t, det, "email+test-")
	assertNotMatched(t, det, "Hi +T2A")
	assertNotMatched(t, det, "a+b")
	assertNotMatched(t, det, "C++")
}
