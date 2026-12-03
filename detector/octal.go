package detector

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/HuTa0kj/poly-decode/decoder"
)

// OctalDetector detects plain octal digit strings. Ordinary numbers
// look exactly like octal, so a match additionally requires at least
// six digits and fully printable decoded bytes, and confidence is
// capped low.
type OctalDetector struct{}

func (d *OctalDetector) Name() string { return "octal" }

func (d *OctalDetector) Detect(input []byte) Detection {
	const enc = "octal"
	s := strings.TrimSpace(string(input))
	digits := countOctalDigits(s)
	if digits < 6 {
		return notMatched(enc)
	}
	r := (&decoder.OctalDecoder{}).Decode(input)
	if r.Error != nil || !r.Changed {
		return notMatched(enc)
	}
	p := textQuality(r.Output)
	if p < 0.85 {
		return notMatched(enc)
	}
	conf := 0.5
	if digits >= 12 {
		conf += 0.1
	}
	if p == 1 {
		conf += 0.05
	}
	if conf > 0.65 {
		conf = 0.65
	}
	ev := []string{
		fmt.Sprintf("%d octal digits", digits),
		"decodes to printable text",
	}
	return matched(enc, conf, ev, r.Output)
}

// octalEscapeRe matches one backslash octal escape.
var octalEscapeRe = regexp.MustCompile(`\\[0-7]{1,3}`)

// OctalEscapeDetector detects backslash octal escapes. A single
// escape fragment appears in ordinary text such as file paths, so a
// match requires at least two.
type OctalEscapeDetector struct{}

func (d *OctalEscapeDetector) Name() string { return "octal-escape" }

func (d *OctalEscapeDetector) Detect(input []byte) Detection {
	const enc = "octal-escape"
	seqs := octalEscapeRe.FindAllString(string(input), -1)
	if len(seqs) < 2 {
		return notMatched(enc)
	}
	r, ok := runDecode(&decoder.OctalEscapeDecoder{}, input)
	if !ok {
		return notMatched(enc)
	}
	conf := 0.6
	if len(seqs) >= 3 {
		conf += 0.2
	} else {
		conf += 0.1
	}
	if textQuality(r.Output) >= 0.9 {
		conf += 0.15
	}
	if hasDecoderNote(r, "malformed") {
		conf -= 0.1
	}
	ev := append(fragments(seqs, 4), fmt.Sprintf("%d octal escapes", len(seqs)))
	return matched(enc, conf, ev, r.Output)
}

func countOctalDigits(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '7' {
			n++
		}
	}
	return n
}
