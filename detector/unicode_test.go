package detector_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/detector"
)

func TestUnicodeDetection(t *testing.T) {
	det := &detector.UnicodeDetector{}
	assertMatched(t, det, "\\u0041", 0.45)
	d := assertMatched(t, det, "\\u0041\\u0042\\u0043", 0.7)
	if !hasEvidence(d, "3 unicode escapes") {
		t.Errorf("unicode: evidence = %v, want escape count", d.Evidence)
	}
	// Surrogate pairs decode to non-ASCII, which adds confidence.
	assertMatched(t, det, "\\uD83D\\uDE00", 0.6)
	// A long escape run is the strongest signal.
	assertMatched(t, det, "\\u4f60\\u597d\\u4e16\\u754c\\u0021\\u0021\\u0021\\u0021", 0.85)
	// The ES6 code point form detects like the fixed-width form.
	assertMatched(t, det, "\\u{1F600}", 0.5)
	assertMatched(t, det, "\\u{4F60}\\u{597D}", 0.6)
}

func TestUnicodeDetectionNegative(t *testing.T) {
	det := &detector.UnicodeDetector{}
	// Windows paths contain "\U", not "\u" with hex digits.
	assertNotMatched(t, det, "C:\\Users\\public")
	// A malformed escape is not a candidate.
	assertNotMatched(t, det, "a\\uZZZZb")
	// UTF-8 text alone is not an escape format.
	assertNotMatched(t, det, "中文不是转义")
	// A braced form that fails to decode is not a candidate.
	assertNotMatched(t, det, "\\u{110000}")
	assertNotMatched(t, det, "a\\u{12")
}
