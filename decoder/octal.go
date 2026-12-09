package decoder

import (
	"fmt"
	"strings"
)

// OctalDecoder decodes a string of octal digits grouped the way C
// compilers read octal escapes: at most three digits per byte, with
// fewer digits when three would exceed 0377. For example "777" is
// read as the bytes 0o77 and 0o7.
type OctalDecoder struct{}

func (d *OctalDecoder) Name() string { return "octal" }

func (d *OctalDecoder) Decode(input []byte) Result {
	s := strings.TrimSpace(string(input))
	if s == "" {
		return unchanged(input, nil)
	}
	if len(s) < 3 {
		return unchanged(input, fmt.Errorf("octal: input too short"))
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '7' {
			return unchanged(input, fmt.Errorf("octal: invalid character %q", s[i]))
		}
	}
	output := make([]byte, 0, len(s)/3+1)
	for i := 0; i < len(s); {
		n := 1
		if i+3 <= len(s) && octalValue(s[i:i+3]) <= 0xFF {
			n = 3
		} else if i+2 <= len(s) {
			n = 2
		}
		output = append(output, byte(octalValue(s[i:i+n])))
		i += n
	}
	return decoded(input, output, nil)
}

// OctalEscapeDecoder decodes backslash octal escapes such as
// "\150\151". Text outside of escape sequences is kept as is. An
// escape takes at most three octal digits; when three digits would
// exceed 0377 the parser falls back to two and the remaining digits
// are treated as literal text, like a C lexer would.
type OctalEscapeDecoder struct{}

func (d *OctalEscapeDecoder) Name() string { return "octal-escape" }

func (d *OctalEscapeDecoder) Decode(input []byte) Result {
	output := make([]byte, 0, len(input))
	var invalid int
	for i := 0; i < len(input); {
		if input[i] != '\\' {
			output = append(output, input[i])
			i++
			continue
		}
		n := 0
		for n < 3 && i+1+n < len(input) && input[i+1+n] >= '0' && input[i+1+n] <= '7' {
			n++
		}
		if n == 0 {
			invalid++
			output = append(output, '\\')
			i++
			continue
		}
		if n == 3 && octalValue(string(input[i+1:i+4])) > 0xFF {
			n = 2
		}
		output = append(output, byte(octalValue(string(input[i+1:i+1+n]))))
		i += 1 + n
	}
	meta := map[string]any{}
	if invalid > 0 {
		meta["malformed_escapes"] = invalid
	}
	r := decoded(input, output, meta)
	if invalid > 0 {
		addNote(r.Metadata, "%d malformed escapes left as is", invalid)
	}
	return r
}

// octalValue computes the value of a string of octal digits.
func octalValue(digits string) int {
	v := 0
	for i := 0; i < len(digits); i++ {
		v = v*8 + int(digits[i]-'0')
	}
	return v
}
