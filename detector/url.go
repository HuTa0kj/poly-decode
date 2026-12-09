package detector

import (
	"bytes"
	"fmt"
	"regexp"
	"unicode/utf8"

	"github.com/HuTa0kj/poly-decode/decoder"
)

// urlEscapeRe matches one valid percent escape.
var urlEscapeRe = regexp.MustCompile(`%[0-9a-fA-F]{2}`)

// URLQueryDetector detects percent-encoding under query semantics,
// where "+" decodes to a space. A match requires at least one valid
// %XX escape and a query decode that changes the input, so plain
// text with a stray "+" does not match.
type URLQueryDetector struct{}

func (d *URLQueryDetector) Name() string { return "url-query" }

func (d *URLQueryDetector) Detect(input []byte) Detection {
	const enc = "url-query"
	count, frags := matchFragments(input, urlEscapeRe, 4)
	if count == 0 {
		return notMatched(enc)
	}
	r := (&decoder.URLQueryDecoder{}).Decode(input)
	if r.Error != nil || !r.Changed {
		return notMatched(enc)
	}
	conf := urlConfidence(count, len(input), r)
	var ev []string
	ev = append(ev, frags...)
	ev = append(ev, fmt.Sprintf("%d percent escapes", count))
	if bytes.IndexByte(input, '+') >= 0 {
		ev = append(ev, "'+' would decode to a space")
	}
	return matched(enc, conf, ev, r.Output)
}

// URLPathDetector detects percent-encoding under path semantics,
// where "+" is kept as a literal plus.
type URLPathDetector struct{}

func (d *URLPathDetector) Name() string { return "url-path" }

func (d *URLPathDetector) Detect(input []byte) Detection {
	const enc = "url-path"
	count, frags := matchFragments(input, urlEscapeRe, 4)
	if count == 0 {
		return notMatched(enc)
	}
	r := (&decoder.URLPathDecoder{}).Decode(input)
	if r.Error != nil || !r.Changed {
		return notMatched(enc)
	}
	conf := urlConfidence(count, len(input), r)
	ev := append(frags, fmt.Sprintf("%d percent escapes", count))
	return matched(enc, conf, ev, r.Output)
}

// urlConfidence scores percent-encoding by escape coverage and the
// quality of the decoded text. The %XX form has a low false-positive
// rate, so confidence starts comparatively high.
func urlConfidence(n, inputLen int, r decoder.Result) float64 {
	conf := 0.5
	coverage := float64(n*3) / float64(inputLen)
	switch {
	case coverage >= 0.9:
		conf += 0.35
	case coverage >= 0.5:
		conf += 0.2
	default:
		conf += 0.05
	}
	if utf8.Valid(r.Output) {
		conf += 0.05
	}
	if textQuality(r.Output) >= 0.9 {
		conf += 0.05
	}
	return conf
}
