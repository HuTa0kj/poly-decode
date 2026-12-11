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

// utf7XXE is the classic UTF-7 XXE wrapper: the document declares the
// charset and carries one single long shift sequence covering the
// whole payload, so no ASCII keyword is ever visible.
const utf7XXE = `<?xml version="1.0" encoding="UTF-7"?>+ADwAIQBEAE8AQwBUAFkAUABFACAAcgAgAFsAPAAhAEUATgBUAEkAVABZACAAZQAgAFMAWQBTAFQARQBNACAAIgBmAGkAbABlADoALwAvAC8AZQB0AGMALwBwAGEAcwBzAHcAZAAiAD4AXQA+ADwAcgA+ACYAZQA7ADwALwByAD4-`

func TestUTF7DetectionDeclared(t *testing.T) {
	det := &detector.UTF7Detector{}
	// The declaration carries a lone sequence that would otherwise be
	// too ambiguous on its own.
	d := assertMatched(t, det, utf7XXE, 0.75)
	if !hasEvidence(d, "declares the UTF-7 charset") {
		t.Errorf("utf7: evidence = %v, want declaration", d.Evidence)
	}
	// A short lone sequence also rides on the declaration.
	assertMatched(t, det, `<?xml version="1.0" encoding="UTF-7"?>+AGE-`, 0.75)
}

func TestUTF7DetectionUndeclaredLongRun(t *testing.T) {
	det := &detector.UTF7Detector{}
	// A lone long sequence without a declaration is not accepted: the
	// same shape is what a standard Base64 string containing a "+"
	// produces, and the ambiguity is not resolvable without the
	// declaration. Manual -t utf7 still decodes it.
	assertNotMatched(t, det, "+ADwAIQBEAE8AQwBUAFkAUABFACAAcgAgAFsAPAAhAEUATgBUAEkAVABZACAAZQAgAFMAWQBTAFQARQBNACAAIgBmAGkAbABlADoALwAvAC8AZQB0AGMALwBwAGEAcwBzAHcAZAAiAD4AXQA+ADwAcgA+ACYAZQA7ADwALwByAD4-")
	// The eval corpus regression: a Base64 intermediate whose embedded
	// "+" opens a long run must keep decoding as Base64.
	assertNotMatched(t, det, "YmFzaCAtaSA+Jj4gL2Rldi90Y3AvMTI3LjAuMC4xIDQ0NDAgMD4mMQ==")
}

func TestUTF7DetectionNegative(t *testing.T) {
	det := &detector.UTF7Detector{}
	// A lone potential sequence is too ambiguous in plain text.
	assertNotMatched(t, det, "email+test-")
	assertNotMatched(t, det, "Hi +T2A")
	assertNotMatched(t, det, "a+b")
	assertNotMatched(t, det, "C++")
	// A declaration without any decodable sequence changes nothing.
	assertNotMatched(t, det, `<?xml version="1.0" encoding="UTF-7"?>plain text`)
	// An ill-formed lone sequence fails the decode validity gate even
	// with a declaration.
	assertNotMatched(t, det, `<?xml version="1.0" encoding="UTF-7"?>+A="`)
}
