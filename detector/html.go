package detector

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/HuTa0kj/poly-decode/decoder"
)

// entityRe matches entity-like sequences: numeric character
// references, which may omit the trailing semicolon under HTML5
// legacy rules, and short named entities with a trailing semicolon.
var entityRe = regexp.MustCompile(`&(?:#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[a-zA-Z][a-zA-Z0-9]{1,9};)`)

// commonEntities are the entities that appear most often in real
// payloads.
var commonEntities = []string{"&amp;", "&lt;", "&gt;", "&quot;", "&#39;", "&#x27;", "&nbsp;"}

// HTMLDetector detects HTML entities. A match requires at least one
// entity-like sequence and an HTML decode that changes the input.
type HTMLDetector struct{}

func (d *HTMLDetector) Name() string { return "html" }

func (d *HTMLDetector) Detect(input []byte) Detection {
	const enc = "html"
	entities := entityRe.FindAllString(string(input), -1)
	if len(entities) == 0 {
		return notMatched(enc)
	}
	r, ok := runDecode(&decoder.HTMLDecoder{}, input)
	if !ok {
		return notMatched(enc)
	}
	conf := 0.55
	switch n := len(entities); {
	case n >= 3:
		conf += 0.2
	case n >= 2:
		conf += 0.1
	default:
		conf += 0.05
	}
	if containsAny(string(input), commonEntities) {
		conf += 0.1
	}
	if textQuality(r.Output) >= 0.9 {
		conf += 0.1
	}
	ev := append(fragments(entities, 4), fmt.Sprintf("%d entities", len(entities)))
	return matched(enc, conf, ev, r.Output)
}

// containsAny reports whether s contains one of the needles.
func containsAny(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}
