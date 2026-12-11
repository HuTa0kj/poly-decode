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

// utf7CharsetRe matches an explicit charset declaration naming UTF-7:
// the encoding attribute of an XML prolog or a charset= parameter as
// found in Content-Type and mail headers. The value spelling is
// case-insensitive and tolerates utf7, utf-7 and utf_7.
var utf7CharsetRe = regexp.MustCompile(`(?i)(?:encoding|charset)\s*=\s*["']?\s*utf[-_]?7`)

// UTF7Detector detects UTF-7 shift sequences. A lone "+" fragment
// appears in ordinary text such as e-mail addresses, so a lone short
// sequence does not match on its own, and a lone long one would
// capture standard Base64 strings that happen to contain a "+". The
// exemption that exists is the explicit charset declaration: for
// UTF-7 to reach a parser at all, the document or request must
// declare it, so a self-declared lone sequence is safe to accept —
// real payloads are typically one single long sequence covering the
// whole document.
type UTF7Detector struct{}

func (d *UTF7Detector) Name() string { return "utf7" }

func (d *UTF7Detector) Detect(input []byte) Detection {
	const enc = "utf7"
	count, frags := matchFragments(input, utf7RunRe, 4)
	declared := utf7CharsetRe.Match(input)
	r, ok := runDecode(&decoder.UTF7Decoder{}, input)
	if !ok {
		return notMatched(enc)
	}
	// A declaration alone is not enough: at least one potential
	// sequence must exist, otherwise the only change the decoder could
	// make is dropping stray "+" fragments.
	if count == 0 || (count < 2 && !declared) {
		return notMatched(enc)
	}
	conf := 0.5
	switch {
	case count >= 3:
		conf += 0.25
	case count >= 2:
		conf += 0.1
	default:
		// A single sequence only reaches here through a declaration.
		conf += 0.1
	}
	if declared {
		conf += 0.2
	}
	nonASCII := hasNonASCII(string(r.Output))
	if nonASCII {
		conf += 0.15
	}
	if decoder.MetaInt(r.Metadata, "ill_formed_sequences") > 0 {
		conf -= 0.1
	}
	var ev []string
	ev = append(ev, frags...)
	ev = append(ev, fmt.Sprintf("%d shift sequences", count))
	if declared {
		ev = append(ev, "declares the UTF-7 charset")
	}
	if nonASCII {
		ev = append(ev, "decodes to non-ASCII text")
	}
	return matched(enc, conf, ev, r.Output)
}
