package detector

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/HuTa0kj/poly-decode/decoder"
)

// minBase64Len is the shortest input considered for base64
// detection. Shorter strings are far too ambiguous.
const minBase64Len = 8

// minBase64Quality is the minimum share of printable content in the
// decoded bytes. Charset and decode validity alone do not make a
// base64 candidate; the decoded result must look like text.
const minBase64Quality = 0.85

// Base64Detector detects Base64 with a deliberately conservative
// policy. Matching the alphabet and decoding successfully are not
// enough: the decoded bytes must be interpretable text. Inputs such
// as "helloworld", "deadbeef" or "12345678" are rejected even though
// they are valid base64, because their decoded bytes are not text.
type Base64Detector struct{}

func (d *Base64Detector) Name() string { return "base64" }

func (d *Base64Detector) Detect(input []byte) Detection {
	const enc = "base64"
	s := stripAllWhitespace(string(input))
	if len(s) < minBase64Len || !isBase64Charset(s) {
		return notMatched(enc)
	}
	r := (&decoder.Base64Decoder{}).Decode(input)
	if r.Error != nil || !r.Changed {
		return notMatched(enc)
	}
	p := textQuality(r.Output)
	if p < minBase64Quality {
		return notMatched(enc)
	}
	hasPad := strings.Contains(s, "=")
	hasLower := strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyz")
	hasUpper := strings.ContainsAny(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	hasDigit := strings.ContainsAny(s, "0123456789")
	hasSpecial := strings.ContainsAny(s, "+/-_")

	conf := 0.4
	if hasPad {
		conf += 0.25
	}
	switch {
	case hasLower && hasUpper && hasDigit:
		conf += 0.15
	case (hasLower || hasUpper) && hasDigit:
		conf += 0.1
	}
	if hasSpecial {
		conf += 0.1
	}
	if !hasDigit && !hasUpper && !hasPad && !hasSpecial {
		// Word-like: pure lowercase letters rarely encode anything.
		conf = 0.35
	}
	if utf8.Valid(r.Output) {
		conf += 0.05
	}
	var ev []string
	ev = append(ev, fmt.Sprintf("%d base64 characters", len(s)))
	if hasPad {
		ev = append(ev, "padding '=' present")
	}
	if variant, ok := r.Metadata["variant"].(string); ok {
		ev = append(ev, "variant "+variant)
	}
	ev = append(ev, "decodes to printable text")
	return matched(enc, conf, ev, r.Output)
}

// stripAllWhitespace removes spaces, tabs and line breaks.
func stripAllWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// isBase64Charset reports whether s only contains base64 alphabet
// and padding characters, standard and URL safe alike.
func isBase64Charset(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '+' || c == '/' || c == '-' || c == '_' || c == '=':
		default:
			return false
		}
	}
	return true
}
