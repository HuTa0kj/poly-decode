package detector_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/detector"
)

func TestBase64Detection(t *testing.T) {
	det := &detector.Base64Detector{}
	d := assertMatched(t, det, "SGVsbG8=", 0.8)
	if !hasEvidence(d, "padding '=' present") {
		t.Errorf("base64: evidence = %v, want padding note", d.Evidence)
	}
	assertMatched(t, det, "YWRtaW46YWRtaW4=", 0.8)
	// UTF-8 text without padding still qualifies through the decoded
	// result, at moderate confidence.
	assertMatched(t, det, "5L2g5aW9", 0.55)
}

// TestBase64DetectionConservative is the core of the conservative
// policy: alphabet membership and a successful decode are not
// sufficient. Inputs whose decoded bytes are not text are rejected.
func TestBase64DetectionConservative(t *testing.T) {
	det := &detector.Base64Detector{}
	for _, in := range []string{
		"helloworld",  // plain word, decodes to binary garbage
		"deadbeef",    // hex literal, decodes to binary garbage
		"12345678",    // ordinary number, decodes to binary garbage
		"abcdefgh",    // decodes to non-text bytes
		"password",    // plain word, decodes to binary garbage
		"SGVsbG8==",   // malformed padding
		"a-b_c=extra", // not a base64 string as a whole
	} {
		assertNotMatched(t, det, in)
	}
}

func TestBase64DetectionNegative(t *testing.T) {
	det := &detector.Base64Detector{}
	assertNotMatched(t, det, "plain text")
	assertNotMatched(t, det, "short")
	assertNotMatched(t, det, "")
}
