package decoder

import (
	"bytes"
	"unicode/utf8"
)

// XMLDecoder unescapes XML entities: the five predefined named ones
// and numeric character references. Anything else, such as HTML-only
// named entities, a missing semicolon or an uppercase "x" in a hex
// reference, is ill-formed XML and is left unchanged and reported in
// the notes. Unlike HTML, numeric references are not mapped through
// Windows-1252.
type XMLDecoder struct{}

func (d *XMLDecoder) Name() string { return "xml" }

func (d *XMLDecoder) Decode(input []byte) Result {
	output := make([]byte, 0, len(input))
	var unknown, replaced int
	for i := 0; i < len(input); {
		if input[i] != '&' {
			output = append(output, input[i])
			i++
			continue
		}
		r, w, st := parseXMLEntity(input[i:])
		switch st {
		case xmlEntityOK:
			output = utf8.AppendRune(output, r)
			i += w
		case xmlEntityReplaced:
			replaced++
			output = utf8.AppendRune(output, r)
			i += w
		default:
			unknown++
			output = append(output, '&')
			i++
		}
	}
	meta := map[string]any{}
	if unknown > 0 {
		meta["unknown_entities"] = unknown
	}
	r := decoded(input, output, meta)
	if unknown > 0 {
		addNote(r.Metadata, "%d unknown or ill-formed entities left as is", unknown)
	}
	if replaced > 0 {
		addNote(r.Metadata, "%d numeric references outside the XML character range replaced with U+FFFD", replaced)
	}
	return r
}

type xmlEntityStatus int

const (
	xmlEntityInvalid xmlEntityStatus = iota
	xmlEntityOK
	xmlEntityReplaced
)

// xmlNamedEntities holds the five entities predefined by XML.
var xmlNamedEntities = map[string]rune{
	"&lt;":   '<',
	"&gt;":   '>',
	"&amp;":  '&',
	"&apos;": '\'',
	"&quot;": '"',
}

// parseXMLEntity parses one entity reference at the start of b, which
// begins with '&'. It returns the decoded rune, the number of bytes
// consumed and the parse status.
func parseXMLEntity(b []byte) (rune, int, xmlEntityStatus) {
	// Numeric character references: &#[0-9]+; and &#x[0-9a-fA-F]+;.
	// XML requires a lowercase "x" and a terminating semicolon.
	if len(b) >= 3 && b[1] == '#' {
		start, base := 2, 10
		if b[2] == 'x' {
			start, base = 3, 16
		}
		i := start
		for i < len(b) && b[i] != ';' && i-start < 8 {
			i++
		}
		if i == start || i >= len(b) || b[i] != ';' {
			return 0, 0, xmlEntityInvalid
		}
		v, ok := parseUintBase(b[start:i], base)
		if !ok || v > 0x10FFFF {
			return 0, 0, xmlEntityInvalid
		}
		c := rune(v)
		if c == 0 || (c >= 0xD800 && c <= 0xDFFF) {
			return utf8.RuneError, i + 1, xmlEntityReplaced
		}
		return c, i + 1, xmlEntityOK
	}
	// Predefined named entities, at most "&apos;" (six bytes).
	limit := len(b)
	if limit > 6 {
		limit = 6
	}
	end := bytes.IndexByte(b[:limit], ';')
	if end > 1 {
		if r, ok := xmlNamedEntities[string(b[:end+1])]; ok {
			return r, end + 1, xmlEntityOK
		}
	}
	return 0, 0, xmlEntityInvalid
}

// parseUintBase parses digits in the given base.
func parseUintBase(digits []byte, base int) (int64, bool) {
	var v int64
	for _, c := range digits {
		var d int64
		switch {
		case c >= '0' && c <= '9':
			d = int64(c - '0')
		case c >= 'a' && c <= 'f' && base == 16:
			d = int64(c-'a') + 10
		case c >= 'A' && c <= 'F' && base == 16:
			d = int64(c-'A') + 10
		default:
			return 0, false
		}
		v = v*int64(base) + d
	}
	return v, true
}
