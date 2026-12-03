package detector

import (
	"fmt"
	"regexp"

	"github.com/HuTa0kj/poly-decode/decoder"
)

// utf7RunRe matches a potential UTF-7 shift sequence: "+" plus a run
// of at least two modified base64 characters, optionally closed by
// "-".
var utf7RunRe = regexp.MustCompile(`\+[A-Za-z0-9+/]{2,}-?`)

// UTF7Detector detects UTF-7 shift sequences. A lone "+" fragment
// appears in ordinary text such as e-mail addresses, so a match
// requires at least two potential sequences.
type UTF7Detector struct{}

func (d *UTF7Detector) Name() string { return "utf7" }

func (d *UTF7Detector) Detect(input []byte) Detection {
	const enc = "utf7"
	runs := utf7RunRe.FindAllString(string(input), -1)
	if len(runs) < 2 {
		return notMatched(enc)
	}
	r, ok := runDecode(&decoder.UTF7Decoder{}, input)
	if !ok {
		return notMatched(enc)
	}
	conf := 0.5
	if len(runs) >= 3 {
		conf += 0.25
	} else {
		conf += 0.1
	}
	nonASCII := hasNonASCII(string(r.Output))
	if nonASCII {
		conf += 0.15
	}
	if hasDecoderNote(r, "ill-formed") {
		conf -= 0.1
	}
	var ev []string
	ev = append(ev, fragments(runs, 4)...)
	ev = append(ev, fmt.Sprintf("%d shift sequences", len(runs)))
	if nonASCII {
		ev = append(ev, "decodes to non-ASCII text")
	}
	return matched(enc, conf, ev, r.Output)
}
