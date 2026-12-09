package decoder

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// HexDecoder decodes hexadecimal byte strings such as "68656c6c6f".
// Byte pairs may be separated by a single space, colon, hyphen or
// comma, and each pair may carry a "0x" prefix. The input must be a
// hexadecimal byte string as a whole; mixed content fails with an
// error.
type HexDecoder struct{}

func (d *HexDecoder) Name() string { return "hex" }

func (d *HexDecoder) Decode(input []byte) Result {
	s := strings.TrimSpace(string(input))
	if s == "" {
		return unchanged(input, nil)
	}
	clean, separated, err := normalizeHex(s)
	if err != nil {
		return unchanged(input, err)
	}
	output, err := hex.DecodeString(clean)
	if err != nil {
		return unchanged(input, err)
	}
	return decoded(input, output, map[string]any{"separated": separated})
}

// normalizeHex strips separators and 0x prefixes from a hexadecimal
// byte string and returns the clean hex digits plus whether a
// separator was used.
func normalizeHex(s string) (string, bool, error) {
	// Fast path: a plain contiguous hex string.
	if isHexString(s) {
		return s, false, nil
	}
	var b strings.Builder
	b.Grow(len(s))
	separated := false
	prevSep := true // the start of the string counts as a separator position
	for i := 0; i < len(s); {
		// "0x" or "0X" prefix in front of a hex digit.
		if s[i] == '0' && i+2 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X') && isHexDigit(s[i+2]) {
			i += 2
			continue
		}
		switch {
		case isHexDigit(s[i]):
			b.WriteByte(s[i])
			i++
			prevSep = false
		case isHexSeparator(s[i]):
			if prevSep {
				return "", false, fmt.Errorf("hex: misplaced separator %q", s[i])
			}
			separated = true
			prevSep = true
			i++
		default:
			return "", false, fmt.Errorf("hex: invalid character %q", s[i])
		}
	}
	if prevSep && b.Len() > 0 {
		return "", false, fmt.Errorf("hex: trailing separator")
	}
	clean := b.String()
	if len(clean)%2 != 0 {
		return "", false, fmt.Errorf("hex: odd-length input")
	}
	return clean, separated, nil
}

// HexEscapeDecoder decodes \xNN escape sequences (the C hex escape
// notation). Text outside of escape sequences is kept as is.
type HexEscapeDecoder struct{}

func (d *HexEscapeDecoder) Name() string { return "hex-escape" }

func (d *HexEscapeDecoder) Decode(input []byte) Result {
	output := make([]byte, 0, len(input))
	var invalid int
	for i := 0; i < len(input); {
		if input[i] != '\\' || i+1 >= len(input) || (input[i+1] != 'x' && input[i+1] != 'X') {
			output = append(output, input[i])
			i++
			continue
		}
		if i+4 > len(input) || !isHexDigit(input[i+2]) || !isHexDigit(input[i+3]) {
			invalid++
			output = append(output, '\\')
			i++
			continue
		}
		output = append(output, hexValue(input[i+2])<<4|hexValue(input[i+3]))
		i += 4
	}
	meta := map[string]any{}
	if invalid > 0 {
		meta["malformed_escapes"] = invalid
	}
	r := decoded(input, output, meta)
	if invalid > 0 {
		addNote(r.Metadata, "%d malformed \\x sequences left as is", invalid)
	}
	return r
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isHexDigit(s[i]) {
			return false
		}
	}
	return true
}

func isHexSeparator(c byte) bool {
	return c == ' ' || c == ':' || c == '-' || c == ','
}

func hexValue(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default: // 'A' to 'F'
		return c - 'A' + 10
	}
}
