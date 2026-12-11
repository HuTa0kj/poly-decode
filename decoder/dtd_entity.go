package decoder

import "bytes"

// DTDEntityDecoder resolves general entity references (&name;) against
// the internal entity declarations (<!ENTITY name "value">) declared
// in the same document. This restores what an XML parser does with
// the internal subset: payload techniques split attack strings across
// short-named declarations precisely so that no full keyword ever
// appears in the raw text, so recovering the references is its own
// decoding layer, separate from entity unescaping.
//
// The scan is a single pass:
//   - CDATA sections are literal text and are copied verbatim.
//   - Recognized declarations (internal, external, parameter) are
//     copied verbatim as well: a declaration's value is not expanded
//     inside the declaration itself, and an unrecognized <!ENTITY
//     token skips past its keyword so its text is not re-scanned.
//   - References to declared names expand; values are used verbatim,
//     so character references inside a value stay encoded until a
//     later XML layer expands them. A value may chain into other
//     declarations; that expansion runs recursively with cycle
//     detection and a depth cap, and two output caps keep "billion
//     laughs" style growth bounded: one per document, shared by every
//     reference, so N references cannot multiply the output N times.
//   - External declarations (SYSTEM/PUBLIC) are counted but never
//     resolved, since resolving them would mean fetching a resource.
//   - References to undeclared names pass through for the XML layer.
//
// The pass requires declarations to appear before the references that
// use them, which is what the XML spec mandates for the internal
// subset. The declaration scan runs over the whole input instead of
// only a well-formed DOCTYPE wrapper, since attack payloads carry
// mangled wrappers; the paired detector gates what this leniency
// accepts. Anything a cap rejects is left as is and reported in the
// notes.
type DTDEntityDecoder struct{}

func (d *DTDEntityDecoder) Name() string { return "dtd-entity" }

func (d *DTDEntityDecoder) Decode(input []byte) Result {
	internal := map[string]string{}
	var external int
	output := make([]byte, 0, len(input))
	// The expansion budget is per document, not per reference: every
	// reference spends from the same pool, so a value referenced many
	// times cannot grow the output proportionally.
	budget := maxDocumentExpandBytes
	var resolved, cycles, capped int
	for i := 0; i < len(input); {
		// CDATA sections are literal text: copy them verbatim.
		if end, ok := cdataSpanEnd(input[i:]); ok {
			output = append(output, input[i:i+end]...)
			i += end
			continue
		}
		if bytes.HasPrefix(input[i:], declOpen) {
			end, name, value, kind := parseDTDEntityDeclaration(input[i:])
			switch kind {
			case dtdInternalDecl:
				if _, dup := internal[name]; !dup {
					internal[name] = value
				}
			case dtdExternalDecl:
				external++
			}
			if kind != dtdUnknownDecl {
				output = append(output, input[i:i+end]...)
				i += end
				continue
			}
			// Unrecognized token: skip past the keyword so that its
			// text is not re-scanned as document content.
			output = append(output, input[i:i+len(declOpen)]...)
			i += len(declOpen)
			continue
		}
		if input[i] == '&' {
			if name, end := parseEntityRefName(input[i:]); end > 0 {
				if value, ok := internal[name]; ok {
					if budget <= 0 {
						capped++
						output = append(output, input[i:i+end]...)
						i += end
						continue
					}
					e := &dtdExpander{internal: internal, visited: map[string]bool{name: true}, budget: &budget}
					budget -= len(value)
					v, c, capd := e.expand([]byte(value))
					cycles += c
					capped += capd
					resolved++
					output = append(output, v...)
					i += end
					continue
				}
			}
		}
		output = append(output, input[i])
		i++
	}
	meta := map[string]any{
		"declarations": len(internal),
	}
	if resolved > 0 {
		meta["entities_resolved"] = resolved
	}
	if cycles > 0 {
		meta["entity_cycles"] = cycles
	}
	if external > 0 {
		meta["external_declarations"] = external
	}
	r := decoded(input, output, meta)
	if resolved > 0 {
		addNote(r.Metadata, "%d entity references resolved from DTD declarations", resolved)
	}
	if cycles > 0 {
		addNote(r.Metadata, "%d circular entity references left as is", cycles)
	}
	if capped > 0 {
		addNote(r.Metadata, "%d references left as is (expansion depth or output cap reached)", capped)
	}
	if external > 0 {
		addNote(r.Metadata, "%d external entity declarations not resolved (SYSTEM/PUBLIC)", external)
	}
	return r
}

// declOpen opens a general entity declaration keyword. XML is case
// sensitive: the lowercase spelling is not a declaration.
var declOpen = []byte("<!ENTITY")

type dtdDeclKind int

const (
	dtdUnknownDecl dtdDeclKind = iota
	dtdInternalDecl
	dtdExternalDecl
	dtdParameterDecl
)

// maxExpandDepth caps how many entity hops one reference may chain
// through before the rest is left as is.
const maxExpandDepth = 16

// maxDocumentExpandBytes caps the total bytes all references in one
// document may expand to. The budget is shared: the per-reference
// alternative would let N references to one value produce N copies
// and grow the output without bound. A capped reference is left as is
// and counted, so the technique stays visible in the output.
const maxDocumentExpandBytes = 1 << 20

// dtdExpander carries the state of one reference expansion: the
// declaration table, the chain of names currently being expanded and
// a pointer to the document's remaining output budget, shared with
// every other reference in the same decode pass.
type dtdExpander struct {
	internal map[string]string
	visited  map[string]bool
	budget   *int
	cycles   int
	capped   int
}

// expand resolves the declared-name references in text. It returns the
// expanded text plus the cycle and cap counts it hit. Character
// references and references to undeclared names pass through; the XML
// layer owns those.
func (e *dtdExpander) expand(text []byte) ([]byte, int, int) {
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); {
		if text[i] == '&' {
			if name, end := parseEntityRefName(text[i:]); end > 0 {
				if value, ok := e.internal[name]; ok {
					switch {
					case e.visited[name]:
						e.cycles++
					case len(e.visited) >= maxExpandDepth || *e.budget <= 0:
						e.capped++
					default:
						e.visited[name] = true
						*e.budget -= len(value)
						v, _, _ := e.expand([]byte(value))
						delete(e.visited, name)
						out = append(out, v...)
						i += end
						continue
					}
					out = append(out, text[i:i+end]...)
					i += end
					continue
				}
			}
		}
		out = append(out, text[i])
		i++
	}
	return out, e.cycles, e.capped
}

// cdataSpanEnd reports whether b starts a CDATA section and returns
// its full span length: through the closing "]]>", or to the end of b
// when the section is unterminated.
func cdataSpanEnd(b []byte) (int, bool) {
	if !bytes.HasPrefix(b, []byte("<![CDATA[")) {
		return 0, false
	}
	if end := bytes.Index(b, []byte("]]>")); end >= 0 {
		return end + 3, true
	}
	return len(b), true
}

// parseEntityRefName reads a general entity reference at the start of
// b, which begins with '&'. It returns the reference name and the
// length of "&name;", or a zero length when no reference follows.
// Single-character names are valid XML and must be accepted: payload
// techniques pick them precisely because they look harmless.
func parseEntityRefName(b []byte) (string, int) {
	if len(b) < 3 || !isXMLNameStart(b[1]) {
		return "", 0
	}
	j := 2
	for j < len(b) && isXMLNameChar(b[j]) {
		j++
	}
	if j >= len(b) || b[j] != ';' {
		return "", 0
	}
	return string(b[1:j]), j + 1
}

// parseDTDEntityDeclaration parses a general entity declaration at the
// start of b, which begins with declOpen. It returns the full span
// length (through the closing quote for internal declarations, through
// the '>' for external and parameter ones), the name and value of
// internal declarations, and the kind. A span ends at the closing
// quote when the declaration is cut off before its '>', as mangled
// payloads often are.
func parseDTDEntityDeclaration(b []byte) (end int, name, value string, kind dtdDeclKind) {
	i := len(declOpen)
	if !skipSpace(b, &i) {
		return 0, "", "", dtdUnknownDecl
	}
	if i < len(b) && b[i] == '%' {
		// Parameter entities are out of scope; consume them verbatim.
		if gt := bytes.IndexByte(b[i:], '>'); gt >= 0 {
			return i + gt + 1, "", "", dtdParameterDecl
		}
		return len(b), "", "", dtdParameterDecl
	}
	start := i
	if i < len(b) && isXMLNameStart(b[i]) {
		i++
	} else {
		return 0, "", "", dtdUnknownDecl
	}
	for i < len(b) && isXMLNameChar(b[i]) {
		i++
	}
	name = string(b[start:i])
	if !skipSpace(b, &i) {
		return 0, "", "", dtdUnknownDecl
	}
	if i >= len(b) {
		return 0, "", "", dtdUnknownDecl
	}
	if quote := b[i]; quote == '"' || quote == '\'' {
		vend := bytes.IndexByte(b[i+1:], quote)
		if vend < 0 {
			// Unterminated value: the name and everything up to the
			// end still form a usable declaration.
			return len(b), name, string(b[i+1:]), dtdInternalDecl
		}
		return i + vend + 2, name, string(b[i+1 : i+1+vend]), dtdInternalDecl
	}
	if bytes.HasPrefix(b[i:], []byte("SYSTEM")) || bytes.HasPrefix(b[i:], []byte("PUBLIC")) {
		if gt := bytes.IndexByte(b[i:], '>'); gt >= 0 {
			return i + gt + 1, "", "", dtdExternalDecl
		}
		return len(b), "", "", dtdExternalDecl
	}
	return 0, "", "", dtdUnknownDecl
}

// skipSpace advances *i over whitespace and reports whether any was
// found.
func skipSpace(b []byte, i *int) bool {
	start := *i
	for *i < len(b) && isXMLSpace(b[*i]) {
		*i++
	}
	return *i > start
}

func isXMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

// isXMLNameStart reports whether c may start an XML Name. The XML
// spec's full Unicode letter classes are narrowed to the ASCII range
// the payloads at hand use.
func isXMLNameStart(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' || c == ':'
}

// isXMLNameChar reports whether c may continue an XML Name.
func isXMLNameChar(c byte) bool {
	return isXMLNameStart(c) || c >= '0' && c <= '9' || c == '.' || c == '-'
}
