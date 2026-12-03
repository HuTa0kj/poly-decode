package detector_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/detector"
)

func TestOctalDetection(t *testing.T) {
	det := &detector.OctalDetector{}
	assertMatched(t, det, "150145154154157", 0.6)
	assertMatched(t, det, "101102", 0.5)
}

func TestOctalDetectionNegative(t *testing.T) {
	det := &detector.OctalDetector{}
	assertNotMatched(t, det, "777")     // ordinary number, too short
	assertNotMatched(t, det, "123456")  // decodes to non-printable bytes
	assertNotMatched(t, det, "hello")   // not octal digits
	assertNotMatched(t, det, "5551234") // decodes to non-printable bytes
}

func TestOctalEscapeDetection(t *testing.T) {
	det := &detector.OctalEscapeDetector{}
	d := assertMatched(t, det, "\\150\\145", 0.8)
	if !hasEvidence(d, "\\150") {
		t.Errorf("octal-escape: evidence = %v, want fragments", d.Evidence)
	}
	assertMatched(t, det, "\\150\\145\\154\\154\\157", 0.9)
}

func TestOctalEscapeDetectionNegative(t *testing.T) {
	det := &detector.OctalEscapeDetector{}
	// A single escape fragment appears in ordinary paths.
	assertNotMatched(t, det, "C:\\Users")
	assertNotMatched(t, det, "C:\\Temp\\20241001")
	assertNotMatched(t, det, "\\150")
	assertNotMatched(t, det, "a+b")
}
