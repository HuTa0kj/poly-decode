package decoder

import "unicode/utf8"

// UTF7Decoder decodes UTF-7 text per RFC 2152. Shifted sequences
// ("+" plus a run of modified Base64) are decoded to Unicode; text
// outside of them passes through. Sequences that RFC 2152 declares
// ill-formed are left unchanged and reported in the notes.
//
// Per RFC 2152 the modified Base64 alphabet is the RFC 2045 alphabet
// without the pad character, so "+" and "/" both occur inside shifted
// sequences. A sequence ends at the first character outside set B;
// when that character is "-" it is absorbed. A literal "+" is encoded
// as "+-". Leftover bits that do not form a complete 16-bit code unit
// must be zero, otherwise the sequence is ill-formed.
type UTF7Decoder struct{}

func (d *UTF7Decoder) Name() string { return "utf7" }

func (d *UTF7Decoder) Decode(input []byte) Result {
	output := make([]byte, 0, len(input))
	var invalid, lone int
	for i := 0; i < len(input); {
		if input[i] != '+' {
			output = append(output, input[i])
			i++
			continue
		}
		// "+-" encodes a literal plus sign.
		if i+1 < len(input) && input[i+1] == '-' {
			output = append(output, '+')
			i += 2
			continue
		}
		// Collect the run of set B characters.
		runEnd := i + 1
		for runEnd < len(input) && isUTF7SetB(input[runEnd]) {
			runEnd++
		}
		terminated := runEnd < len(input) && input[runEnd] == '-'
		units, ok := utf7RunToUnits(input[i+1 : runEnd])
		if !ok {
			invalid++
			output = append(output, input[i:runEnd]...)
			i = runEnd
			continue
		}
		for k := 0; k < len(units); k++ {
			u := units[k]
			var r rune
			switch {
			case u >= 0xD800 && u <= 0xDBFF:
				if k+1 < len(units) && units[k+1] >= 0xDC00 && units[k+1] <= 0xDFFF {
					r = 0x10000 + (rune(u)-0xD800)<<10 + (rune(units[k+1]) - 0xDC00)
					k++
				} else {
					lone++
					r = utf8.RuneError
				}
			case u >= 0xDC00 && u <= 0xDFFF:
				lone++
				r = utf8.RuneError
			default:
				r = rune(u)
			}
			output = utf8.AppendRune(output, r)
		}
		i = runEnd
		if terminated {
			i++ // absorb the "-"
		}
	}
	meta := map[string]any{}
	if invalid > 0 {
		meta["ill_formed_sequences"] = invalid
	}
	if lone > 0 {
		meta["lone_surrogates"] = lone
	}
	r := decoded(input, output, meta)
	if invalid > 0 {
		addNote(r.Metadata, "%d ill-formed shift sequences left as is", invalid)
	}
	if lone > 0 {
		addNote(r.Metadata, "%d lone surrogates replaced with U+FFFD", lone)
	}
	return r
}

// isUTF7SetB reports whether c belongs to set B of RFC 2152: the
// base64 alphabet of RFC 2045 without the pad character.
func isUTF7SetB(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
		c >= '0' && c <= '9' || c == '+' || c == '/'
}

// utf7RunToUnits decodes a modified Base64 run into UTF-16 code
// units. Bits left over after complete code units must be zero.
func utf7RunToUnits(run []byte) ([]uint16, bool) {
	if len(run) == 0 {
		return nil, false
	}
	var units []uint16
	var cur uint32
	var bits uint
	for _, c := range run {
		v, ok := utf7Base64Value(c)
		if !ok {
			return nil, false
		}
		cur = cur<<6 | v
		bits += 6
		if bits >= 16 {
			bits -= 16
			units = append(units, uint16(cur>>bits))
		}
	}
	if bits > 0 && cur&((1<<bits)-1) != 0 {
		return nil, false
	}
	return units, true
}

func utf7Base64Value(c byte) (uint32, bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return uint32(c - 'A'), true
	case c >= 'a' && c <= 'z':
		return uint32(c-'a') + 26, true
	case c >= '0' && c <= '9':
		return uint32(c-'0') + 52, true
	case c == '+':
		return 62, true
	case c == '/':
		return 63, true
	}
	return 0, false
}
