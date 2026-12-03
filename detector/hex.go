package detector

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/HuTa0kj/poly-decode/decoder"
)

// HexDetector detects hexadecimal byte strings. Detection is
// conservative: a bare hex string is ambiguous with ordinary words
// and numbers, so a match additionally requires at least six hex
// digits and decoded bytes that are at least partly printable text.
// Inputs such as "deadbeef" or "123456" are rejected.
type HexDetector struct{}

func (d *HexDetector) Name() string { return "hex" }

func (d *HexDetector) Detect(input []byte) Detection {
	const enc = "hex"
	s := strings.TrimSpace(string(input))
	digits := countHexDigits(s)
	if digits < 6 {
		return notMatched(enc)
	}
	r := (&decoder.HexDecoder{}).Decode(input)
	if r.Error != nil || !r.Changed {
		return notMatched(enc)
	}
	p := textQuality(r.Output)
	if p < 0.5 {
		return notMatched(enc)
	}
	separated, _ := r.Metadata["separated"].(bool)
	if !separated && p < 0.85 {
		// A bare hex string must decode to text, otherwise ordinary
		// numbers such as "123456" become false candidates.
		return notMatched(enc)
	}
	conf := 0.4
	if separated {
		// An explicit notation (0x prefix or separators) is much less
		// ambiguous than a bare hex string.
		conf = 0.65
	}
	if p >= 0.9 {
		conf += 0.25
	}
	if digits >= 12 {
		conf += 0.05
	}
	var ev []string
	ev = append(ev, fmt.Sprintf("%d hex digits", digits))
	if p >= 0.9 {
		ev = append(ev, "decodes to printable text")
	}
	if separated {
		ev = append(ev, "separated or 0x notation")
	}
	return matched(enc, conf, ev, r.Output)
}

// hexEscapeRe matches one \xNN escape.
var hexEscapeRe = regexp.MustCompile(`\\[xX][0-9a-fA-F]{2}`)

// HexEscapeDetector detects \xNN escape sequences.
type HexEscapeDetector struct{}

func (d *HexEscapeDetector) Name() string { return "hex-escape" }

func (d *HexEscapeDetector) Detect(input []byte) Detection {
	const enc = "hex-escape"
	seqs := hexEscapeRe.FindAllString(string(input), -1)
	if len(seqs) == 0 {
		return notMatched(enc)
	}
	r, ok := runDecode(&decoder.HexEscapeDecoder{}, input)
	if !ok {
		return notMatched(enc)
	}
	conf := 0.6
	switch n := len(seqs); {
	case n >= 3:
		conf += 0.2
	case n >= 2:
		conf += 0.1
	}
	if textQuality(r.Output) >= 0.9 {
		conf += 0.15
	}
	if hasDecoderNote(r, "malformed") {
		conf -= 0.1
	}
	ev := append(fragments(seqs, 4), fmt.Sprintf("%d \\xNN escapes", len(seqs)))
	return matched(enc, conf, ev, r.Output)
}

func countHexDigits(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' {
			n++
		}
	}
	return n
}
