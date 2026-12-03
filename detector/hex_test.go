package detector_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/detector"
)

func TestHexDetection(t *testing.T) {
	det := &detector.HexDetector{}
	assertMatched(t, det, "68656c6c6f", 0.6)
	assertMatched(t, det, "414243", 0.6)
	// Explicit notation is less ambiguous and scores higher.
	bare := assertMatched(t, det, "68656c6c6f", 0.6)
	explicit := assertMatched(t, det, "68 65 6c 6c 6f", 0.8)
	if explicit.Confidence <= bare.Confidence {
		t.Errorf("explicit notation %.2f should outrank bare %.2f",
			explicit.Confidence, bare.Confidence)
	}
}

func TestHexDetectionNegative(t *testing.T) {
	det := &detector.HexDetector{}
	assertNotMatched(t, det, "deadbeef")  // decodes to binary, not text
	assertNotMatched(t, det, "123456")    // ordinary number
	assertNotMatched(t, det, "2024")      // too short
	assertNotMatched(t, det, "hello")     // not hex
	assertNotMatched(t, det, "abcdefghi") // odd length, not decodable
}

func TestHexEscapeDetection(t *testing.T) {
	det := &detector.HexEscapeDetector{}
	d := assertMatched(t, det, "\\x68\\x65\\x6c", 0.9)
	if !hasEvidence(d, "\\x68") {
		t.Errorf("hex-escape: evidence = %v, want fragments", d.Evidence)
	}
	assertMatched(t, det, "a\\x41b", 0.6)
}

func TestHexEscapeDetectionNegative(t *testing.T) {
	det := &detector.HexEscapeDetector{}
	assertNotMatched(t, det, "C:\\xtemp")
	assertNotMatched(t, det, "plain text")
}
