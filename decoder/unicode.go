package decoder

import "unicode/utf8"

// UnicodeDecoder decodes \uXXXX escape sequences in the JSON and
// JavaScript style, including \uD83D\uDE00 surrogate pairs, plus the
// ES6 code point form \u{HEX} with one to six hex digits. Text
// outside of escape sequences is kept as is. Multi-byte UTF-8
// characters in the input are not escapes and pass through untouched.
type UnicodeDecoder struct{}

func (d *UnicodeDecoder) Name() string { return "unicode" }

func (d *UnicodeDecoder) Decode(input []byte) Result {
	output := make([]byte, 0, len(input))
	var invalid, lone int
	for i := 0; i < len(input); {
		if input[i] != '\\' || i+1 >= len(input) || input[i+1] != 'u' {
			output = append(output, input[i])
			i++
			continue
		}
		// ES6 style: \u{HEX}, one to six hex digits in braces.
		if i+2 < len(input) && input[i+2] == '{' {
			cp, w, ok := parseBracedHex(input, i+3)
			if !ok {
				invalid++
				output = append(output, '\\')
				i++
				continue
			}
			i += 3 + w
			output, lone = appendUnicodeRune(output, cp, lone)
			continue
		}
		cp, ok := parseHex4(input, i+2)
		if !ok {
			invalid++
			output = append(output, '\\')
			i++
			continue
		}
		i += 6
		switch {
		case cp >= 0xD800 && cp <= 0xDBFF:
			// High surrogate: combine with a following low surrogate.
			if i+6 <= len(input) && input[i] == '\\' && input[i+1] == 'u' {
				if lo, ok := parseHex4(input, i+2); ok && lo >= 0xDC00 && lo <= 0xDFFF {
					i += 6
					output = utf8.AppendRune(output, 0x10000+(cp-0xD800)<<10+(lo-0xDC00))
					continue
				}
			}
			lone++
			output = utf8.AppendRune(output, utf8.RuneError)
		case cp >= 0xDC00 && cp <= 0xDFFF:
			lone++
			output = utf8.AppendRune(output, utf8.RuneError)
		default:
			output = utf8.AppendRune(output, cp)
		}
	}
	meta := map[string]any{}
	if invalid > 0 {
		meta["malformed_escapes"] = invalid
	}
	if lone > 0 {
		meta["lone_surrogates"] = lone
	}
	r := decoded(input, output, meta)
	if invalid > 0 {
		addNote(r.Metadata, "%d malformed \\u sequences left as is", invalid)
	}
	if lone > 0 {
		addNote(r.Metadata, "%d lone surrogates replaced with U+FFFD", lone)
	}
	return r
}

// appendUnicodeRune appends a single code point as UTF-8, replacing
// lone surrogates with U+FFFD. Braced escapes name a code point
// directly, so a surrogate inside one has no partner to join with.
func appendUnicodeRune(output []byte, cp rune, lone int) ([]byte, int) {
	if cp >= 0xD800 && cp <= 0xDFFF {
		return utf8.AppendRune(output, utf8.RuneError), lone + 1
	}
	return utf8.AppendRune(output, cp), lone
}

// parseHex4 parses four hex digits starting at input[pos].
func parseHex4(input []byte, pos int) (rune, bool) {
	if pos+4 > len(input) {
		return 0, false
	}
	var v rune
	for _, c := range input[pos : pos+4] {
		var d rune
		switch {
		case c >= '0' && c <= '9':
			d = rune(c - '0')
		case c >= 'a' && c <= 'f':
			d = rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = rune(c-'A') + 10
		default:
			return 0, false
		}
		v = v<<4 | d
	}
	return v, true
}

// parseBracedHex parses an ES6 \u{...} body at input[pos]: one to six
// hex digits closed by '}'. It returns the code point and the number
// of bytes consumed from pos, including the closing brace. Anything
// else, such as no digits, more than six, a missing brace or a value
// beyond the Unicode range, is not an escape.
func parseBracedHex(input []byte, pos int) (rune, int, bool) {
	var v rune
	n := 0
	for pos+n < len(input) && isHexDigit(input[pos+n]) {
		v = v<<4 | rune(hexValue(input[pos+n]))
		n++
		if n > 6 {
			return 0, 0, false
		}
	}
	if n == 0 || pos+n >= len(input) || input[pos+n] != '}' {
		return 0, 0, false
	}
	if v > 0x10FFFF {
		return 0, 0, false
	}
	return v, n + 1, true
}
