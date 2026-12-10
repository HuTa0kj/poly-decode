package detector_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/detector"
)

func TestDTDEntityDetection(t *testing.T) {
	det := &detector.DTDEntityDetector{}
	// Six resolved references clear the 0.75 bar the fragmentation
	// technique reaches.
	pure := assertMatched(t, det,
		`<!DOCTYPE x [<!ENTITY a "java."><!ENTITY b "lang."><!ENTITY s "sh"><!ENTITY g "getRuntime"><!ENTITY e "exec"><!ENTITY c "id>/tmp/PWNED">]><object class="&a;&b;Runtime" method="&g;"><void method="&e;"><string>/bin/&s; -c &c;</string></void></object>`, 0.75)
	if !hasEvidence(pure, "references resolved") {
		t.Errorf("dtd-entity: evidence = %v, want resolved count", pure.Evidence)
	}
	// Two references land in the middle band.
	assertMatched(t, det,
		`<!DOCTYPE x [<!ENTITY a "java."><!ENTITY b "lang.">]><object class="&a;&b;Runtime"/>`, 0.6)
}

func TestDTDEntityDetectionNegative(t *testing.T) {
	det := &detector.DTDEntityDetector{}
	// External-only declarations never resolve, so their references
	// stay untouched and there is no candidate.
	assertNotMatched(t, det, `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>`)
	// Declared but unreferenced changes nothing.
	assertNotMatched(t, det, `<!DOCTYPE d [<!ENTITY a "A">]><r/>`)
	// References without declarations change nothing.
	assertNotMatched(t, det, `<r>&nope;</r>`)
	// Plain documents without entity machinery change nothing.
	assertNotMatched(t, det, `<object class="java.lang.Runtime"/>`)
}
