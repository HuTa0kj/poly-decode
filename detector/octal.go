package detector

import (
	"fmt"
	"regexp"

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
	digits := countOctalDigits(input)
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
	count, frags := matchFragments(input, octalEscapeRe, 4)
	if count < 2 {
		return notMatched(enc)
	}
	r, ok := runDecode(&decoder.OctalEscapeDecoder{}, input)
	if !ok {
		return notMatched(enc)
	}
	conf := 0.6
	if count >= 3 {
		conf += 0.2
	} else {
		conf += 0.1
	}
	if textQuality(r.Output) >= 0.9 {
		conf += 0.15
	}
	if decoder.MetaInt(r.Metadata, "malformed_escapes") > 0 {
		conf -= 0.1
	}
	ev := append(frags, fmt.Sprintf("%d octal escapes", count))
	return matched(enc, conf, ev, r.Output)
}

func countOctalDigits(b []byte) int {
	n := 0
	for _, c := range b {
		if c >= '0' && c <= '7' {
			n++
		}
	}
	return n
}
