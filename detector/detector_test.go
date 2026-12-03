// Package detector_test holds the tests for the detector package.
// The tests exercise the public API only.
package detector_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
	"github.com/HuTa0kj/poly-decode/detector"
)

func TestDetectorPairedWithDecoders(t *testing.T) {
	dets := detector.Default().All()
	decs := decoder.Default().All()
	if len(dets) != len(decs) {
		t.Fatalf("%d detectors, %d decoders", len(dets), len(decs))
	}
	for i := range dets {
		if dets[i].Name() != decs[i].Name() {
			t.Errorf("detector %d = %q, decoder %d = %q", i, dets[i].Name(), i, decs[i].Name())
		}
	}
}

// TestNotMatchedConvention verifies that binary garbage matches
// nothing and that unmatched detections carry no confidence, no
// evidence and no decoded output.
func TestNotMatchedConvention(t *testing.T) {
	for _, det := range detector.Default().All() {
		d := det.Detect([]byte{0x00, 0x01, 0x02})
		if d.Matched {
			t.Errorf("%s: matched binary garbage", det.Name())
		}
		if d.Confidence != 0 {
			t.Errorf("%s: confidence = %v on unmatched detection", det.Name(), d.Confidence)
		}
		if len(d.Evidence) != 0 {
			t.Errorf("%s: evidence on unmatched detection: %v", det.Name(), d.Evidence)
		}
		if d.Output != nil {
			t.Errorf("%s: output on unmatched detection", det.Name())
		}
		if d.Encoding != det.Name() {
			t.Errorf("%s: encoding = %q", det.Name(), d.Encoding)
		}
	}
}

// TestDetectionCarriesDecodedOutput verifies that a matched detection
// carries the paired decoder's output.
func TestDetectionCarriesDecodedOutput(t *testing.T) {
	cases := []struct{ name, input, want string }{
		{"url-query", "%2527", "%27"},
		{"base64", "SGVsbG8=", "Hello"},
		{"hex", "68656c6c6f", "hello"},
		{"utf7", "+ADw-script+AD4-", "<script>"},
	}
	for _, c := range cases {
		det, ok := detector.Default().Get(c.name)
		if !ok {
			t.Fatalf("detector %s missing", c.name)
		}
		d := det.Detect([]byte(c.input))
		if !d.Matched {
			t.Fatalf("%s(%q): expected match", c.name, c.input)
		}
		if string(d.Output) != c.want {
			t.Errorf("%s(%q): output = %q, want %q", c.name, c.input, d.Output, c.want)
		}
	}
}

func TestRegistryRules(t *testing.T) {
	reg := detector.NewRegistry()
	if err := reg.Register(&detector.URLQueryDetector{}); err != nil {
		t.Fatalf("first register: %v", err)
	}
	if err := reg.Register(&detector.URLQueryDetector{}); err == nil {
		t.Error("duplicate register accepted")
	}
	if err := reg.Register(nil); err == nil {
		t.Error("nil register accepted")
	}
}

// assertMatched asserts a positive detection with at least minConf
// confidence and returns it.
func assertMatched(t *testing.T, det detector.Detector, input string, minConf float64) detector.Detection {
	t.Helper()
	d := det.Detect([]byte(input))
	if !d.Matched {
		t.Fatalf("%s(%q): expected match", det.Name(), input)
	}
	if d.Confidence < minConf {
		t.Errorf("%s(%q): confidence = %.2f, want >= %.2f", det.Name(), input, d.Confidence, minConf)
	}
	if d.Confidence > 1 {
		t.Errorf("%s(%q): confidence %.2f out of range", det.Name(), input, d.Confidence)
	}
	if d.Encoding != det.Name() {
		t.Errorf("%s(%q): encoding = %q", det.Name(), input, d.Encoding)
	}
	if len(d.Output) == 0 {
		t.Errorf("%s(%q): matched detection without decoded output", det.Name(), input)
	}
	return d
}

// assertNotMatched asserts a negative detection.
func assertNotMatched(t *testing.T, det detector.Detector, input string) {
	t.Helper()
	d := det.Detect([]byte(input))
	if d.Matched {
		t.Errorf("%s(%q): unexpected match, confidence %.2f, evidence %v",
			det.Name(), input, d.Confidence, d.Evidence)
	}
}

func hasEvidence(d detector.Detection, sub string) bool {
	for _, e := range d.Evidence {
		if e == sub || containsFold(e, sub) {
			return true
		}
	}
	return false
}

func containsFold(s, sub string) bool {
	ls := len(sub)
	if ls == 0 {
		return true
	}
	for i := 0; i+ls <= len(s); i++ {
		if equalFold(s[i:i+ls], sub) {
			return true
		}
	}
	return false
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
