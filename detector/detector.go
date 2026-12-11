// Package detector identifies which encodings an input may contain.
// A detector only judges plausibility; the paired decoder performs
// the actual decoding. Detection and decoding are separate on
// purpose: a detection is a candidate, never the unique correct
// answer.
package detector

import (
	"fmt"
	"math"
	"regexp"
	"unicode"
	"unicode/utf8"

	"github.com/HuTa0kj/poly-decode/decoder"
)

// Detection is the unified return value of every detector.
type Detection struct {
	// Encoding names the candidate encoding. It equals the name of the
	// paired decoder, e.g. "url-query".
	Encoding string
	// Matched reports whether the input is a candidate for this
	// encoding at all.
	Matched bool
	// Confidence estimates plausibility in the range [0, 1]. It is 0
	// when Matched is false.
	Confidence float64
	// Evidence lists concrete observations: matched fragments,
	// properties of the decode run and of the decoded result.
	Evidence []string
	// Output holds the decoded bytes produced by the paired decoder
	// for this candidate. It is nil when Matched is false. A matched
	// detection always carries this output: the detector has already
	// run the paired decoder and confirmed that it succeeded and
	// changed the input, so consumers may reuse Output instead of
	// decoding again.
	Output []byte
}

// Detector judges whether input may be written in one encoding
// format. One detector is paired with one decoder, and both share
// the same name.
type Detector interface {
	// Name returns the detector identifier, e.g. "url-query".
	Name() string
	// Detect inspects the input and returns a detection.
	Detect(input []byte) Detection
}

// notMatched returns a negative detection without evidence.
func notMatched(encoding string) Detection {
	return Detection{Encoding: encoding}
}

// matched returns a positive detection with the confidence rounded
// to two decimals and clamped to [0, 1], and the paired decoder's
// output attached. Callers must only pass output from a decode that
// succeeded and changed the input.
func matched(encoding string, confidence float64, evidence []string, output []byte) Detection {
	confidence = math.Round(confidence*100) / 100
	if confidence < 0 {
		confidence = 0
	}
	if confidence > 1 {
		confidence = 1
	}
	return Detection{
		Encoding:   encoding,
		Matched:    true,
		Confidence: confidence,
		Evidence:   evidence,
		Output:     output,
	}
}

// Registry holds detector instances by name.
type Registry struct {
	items  []Detector
	byName map[string]Detector
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{byName: make(map[string]Detector)}
}

// Register adds a detector. It returns an error when the name is
// empty or already taken.
func (r *Registry) Register(d Detector) error {
	if d == nil {
		return fmt.Errorf("detector is nil")
	}
	name := d.Name()
	if name == "" {
		return fmt.Errorf("detector name is empty")
	}
	if _, ok := r.byName[name]; ok {
		return fmt.Errorf("detector %q already registered", name)
	}
	r.items = append(r.items, d)
	r.byName[name] = d
	return nil
}

// MustRegister adds a detector and panics on error. It is meant for
// built-in detectors where a duplicate name is a programming error.
func (r *Registry) MustRegister(d Detector) {
	if err := r.Register(d); err != nil {
		panic(err)
	}
}

// Get looks up a detector by name.
func (r *Registry) Get(name string) (Detector, bool) {
	d, ok := r.byName[name]
	return d, ok
}

// All returns every registered detector in registration order.
func (r *Registry) All() []Detector {
	return r.items
}

// Default returns a registry preloaded with all built-in detectors,
// one per built-in decoder, in the same order.
func Default() *Registry {
	r := NewRegistry()
	for _, d := range []Detector{
		&URLQueryDetector{},
		&URLPathDetector{},
		&UnicodeDetector{},
		&HTMLDetector{},
		&XMLDetector{},
		&HexDetector{},
		&HexEscapeDetector{},
		&OctalDetector{},
		&OctalEscapeDetector{},
		&Base64Detector{},
		&UTF7Detector{},
		&DTDEntityDetector{},
	} {
		r.MustRegister(d)
	}
	return r
}

// runDecode runs a decoder and reports whether it decoded anything.
func runDecode(d decoder.Decoder, input []byte) (decoder.Result, bool) {
	r := d.Decode(input)
	return r, r.Error == nil && r.Changed
}

// matchFragments counts the matches of re in b and collects up to
// limit distinct fragment strings for the evidence. It slices b in
// place instead of materialising every match, so scanning a large
// input stays cheap.
func matchFragments(b []byte, re *regexp.Regexp, limit int) (int, []string) {
	locs := re.FindAllIndex(b, -1)
	if len(locs) == 0 {
		return 0, nil
	}
	seen := make(map[string]bool, limit)
	frags := make([]string, 0, limit)
	for _, loc := range locs {
		frag := string(b[loc[0]:loc[1]])
		if seen[frag] {
			continue
		}
		seen[frag] = true
		frags = append(frags, frag)
		if len(frags) >= limit {
			break
		}
	}
	return len(locs), frags
}

// textQuality measures how text-like decoded bytes are. Valid UTF-8
// is judged per rune with unicode.IsPrint so multi-byte text such as
// Chinese counts fully; anything else is judged per byte.
func textQuality(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	if !utf8.Valid(b) {
		return bytePrintableRatio(b)
	}
	runes := []rune(string(b))
	n := 0
	for _, r := range runes {
		if unicode.IsPrint(r) || r == '\t' || r == '\r' || r == '\n' {
			n++
		}
	}
	return float64(n) / float64(len(runes))
}

// bytePrintableRatio returns the fraction of bytes that are printable
// ASCII or common whitespace.
func bytePrintableRatio(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	n := 0
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E || c == '\t' || c == '\r' || c == '\n' {
			n++
		}
	}
	return float64(n) / float64(len(b))
}

// hasNonASCII reports whether s contains runes outside US-ASCII.
func hasNonASCII(s string) bool {
	for _, r := range s {
		if r > 0x7F {
			return true
		}
	}
	return false
}
