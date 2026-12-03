package decoder

import "html"

// HTMLDecoder unescapes HTML entities, both named ones and numeric
// character references, following the HTML5 rules: legacy entities
// may omit the semicolon and numeric references in the 0x80-0x9F
// range are mapped through Windows-1252.
type HTMLDecoder struct{}

func (d *HTMLDecoder) Name() string { return "html" }

func (d *HTMLDecoder) Decode(input []byte) Result {
	output := html.UnescapeString(string(input))
	return decoded(input, []byte(output), nil)
}
