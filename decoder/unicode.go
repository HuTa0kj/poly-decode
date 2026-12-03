package decoder

import "unicode/utf8"

// UnicodeDecoder decodes \uXXXX escape sequences in the JSON and
// JavaScript style, including \uD83D\uDE00 surrogate pairs. Text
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
	r := decoded(input, output, nil)
	if invalid > 0 {
		addNote(r.Metadata, "%d malformed \\u sequences left as is", invalid)
	}
	if lone > 0 {
		addNote(r.Metadata, "%d lone surrogates replaced with U+FFFD", lone)
	}
	return r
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
