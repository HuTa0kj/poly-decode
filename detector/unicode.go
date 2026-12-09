package detector

import (
	"fmt"
	"regexp"

	"github.com/HuTa0kj/poly-decode/decoder"
)

// unicodeEscapeRe matches one escape: the JSON and JavaScript style
// \uXXXX or the ES6 code point form \u{HEX}.
var unicodeEscapeRe = regexp.MustCompile(`\\u(?:\{[0-9a-fA-F]{1,6}\}|[0-9a-fA-F]{4})`)

// UnicodeDetector detects JSON and JavaScript style \uXXXX escapes
// and ES6 \u{...} code point escapes. A match requires at least one
// escape and a decode that changes the input; multi-byte UTF-8 text
// alone is never treated as an escape format.
type UnicodeDetector struct{}

func (d *UnicodeDetector) Name() string { return "unicode" }

func (d *UnicodeDetector) Detect(input []byte) Detection {
	const enc = "unicode"
	seqs := unicodeEscapeRe.FindAllString(string(input), -1)
	if len(seqs) == 0 {
		return notMatched(enc)
	}
	r, ok := runDecode(&decoder.UnicodeDecoder{}, input)
	if !ok {
		return notMatched(enc)
	}
	conf := 0.45
	switch n := len(seqs); {
	case n >= 8:
		conf += 0.35
	case n >= 3:
		conf += 0.25
	default:
		conf += 0.05
	}
	if hasNonASCII(string(r.Output)) {
		conf += 0.1
	}
	if textQuality(r.Output) >= 0.9 {
		conf += 0.05
	}
	if hasDecoderNote(r, "malformed") {
		conf -= 0.1
	}
	if hasDecoderNote(r, "lone surrogates") {
		conf -= 0.1
	}
	ev := append(fragments(seqs, 4), fmt.Sprintf("%d unicode escapes", len(seqs)))
	return matched(enc, conf, ev, r.Output)
}
