package detector

import (
	"fmt"

	"github.com/HuTa0kj/poly-decode/decoder"
)

// XMLDetector detects XML entities. XML only knows the five
// predefined named entities and numeric references, so HTML-only
// entities such as &nbsp; count against XML and lower the
// confidence.
type XMLDetector struct{}

func (d *XMLDetector) Name() string { return "xml" }

func (d *XMLDetector) Detect(input []byte) Detection {
	const enc = "xml"
	entities := entityRe.FindAllString(string(input), -1)
	if len(entities) == 0 {
		return notMatched(enc)
	}
	r, ok := runDecode(&decoder.XMLDecoder{}, input)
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
	if textQuality(r.Output) >= 0.9 {
		conf += 0.1
	}
	var ev []string
	ev = append(ev, fragments(entities, 4)...)
	ev = append(ev, fmt.Sprintf("%d entities", len(entities)))
	if hasDecoderNote(r, "unknown or ill-formed") {
		conf -= 0.2
		ev = append(ev, "some entities are not valid XML (HTML-only?)")
	}
	if conf < 0.2 {
		conf = 0.2
	}
	return matched(enc, conf, ev, r.Output)
}
