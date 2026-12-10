package detector

import (
	"fmt"

	"github.com/HuTa0kj/poly-decode/decoder"
)

// DTDEntityDetector detects documents that declare internal DTD
// entities and reference them. The declaration alone proves nothing —
// unreferenced declarations are common in legitimate documents — so a
// candidate requires the paired decoder to have actually resolved at
// least one reference. External-only declarations (SYSTEM/PUBLIC)
// never resolve and therefore never match: their references are
// reported by the XML layer as unknown entities instead.
type DTDEntityDetector struct{}

func (d *DTDEntityDetector) Name() string { return "dtd-entity" }

func (d *DTDEntityDetector) Detect(input []byte) Detection {
	const enc = "dtd-entity"
	r, ok := runDecode(&decoder.DTDEntityDecoder{}, input)
	if !ok {
		return notMatched(enc)
	}
	declared := decoder.MetaInt(r.Metadata, "declarations")
	resolved := decoder.MetaInt(r.Metadata, "entities_resolved")
	conf := 0.5
	if resolved >= 3 {
		conf += 0.2
	} else {
		conf += 0.05
	}
	if textQuality(r.Output) >= 0.9 {
		conf += 0.1
	}
	external := decoder.MetaInt(r.Metadata, "external_declarations")
	if external > 0 {
		conf += 0.05
	}
	ev := []string{
		fmt.Sprintf("%d entity declarations", declared),
		fmt.Sprintf("%d references resolved", resolved),
	}
	if external > 0 {
		ev = append(ev, "external entity declared (SYSTEM/PUBLIC)")
	}
	return matched(enc, conf, ev, r.Output)
}
