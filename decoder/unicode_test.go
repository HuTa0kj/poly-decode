package decoder_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
)

func TestUnicodeDecode(t *testing.T) {
	d := &decoder.UnicodeDecoder{}
	for _, c := range []struct{ in, want string }{
		{"\\u0041", "A"},
		{"\\u0041\\u0042", "AB"},
		{"a\\u00e9b", "aéb"},
		{"\\u00C9", "É"}, // uppercase hex
		{"\\uD83D\\uDE00", "\U0001F600"},
		{"x\\u0041y", "xAy"},
		// ES6 code point escapes: one to six hex digits in braces.
		{"\\u{41}", "A"},
		{"\\u{1F600}", "\U0001F600"},
		{"a\\u{E9}b", "aéb"},
		{"\\u{4F60}\\u{597D}", "你好"},
		{"\\u{000041}", "A"}, // leading zeros stay within six digits
		{"x\\u{7F}y", "x\x7fy"},
		{"\\u0000", "\x00"},
		{"no escapes here", "no escapes here"},
		{"中文不是转义", "中文不是转义"}, // UTF-8 content is not an escape format
	} {
		decodeOK(t, d, c.in, c.want, c.in != c.want)
	}
}

func TestUnicodeLoneSurrogates(t *testing.T) {
	d := &decoder.UnicodeDecoder{}
	for _, in := range []string{"\\uD800", "\\uDC00", "\\u{D800}"} {
		r := d.Decode([]byte(in))
		if r.Error != nil {
			t.Fatalf("unicode(%q): %v", in, r.Error)
		}
		if string(r.Output) != "\uFFFD" {
			t.Errorf("unicode(%q) = %q, want U+FFFD", in, r.Output)
		}
		if !hasNote(r, "lone surrogates") {
			t.Errorf("unicode(%q): missing lone surrogate note", in)
		}
	}
}

func TestUnicodeMalformed(t *testing.T) {
	d := &decoder.UnicodeDecoder{}
	for _, in := range []string{"\\uZZZZ", "\\u00", "a\\u0b"} {
		decodeNote(t, d, in, "malformed")
	}
	// Malformed braced forms stay untouched: empty, unterminated,
	// too long or beyond the Unicode range.
	for _, in := range []string{"\\u{}", "\\u{41", "a\\u{", "\\u{0011FFFF}", "\\u{110000}", "\\u{1F60G}"} {
		decodeNote(t, d, in, "malformed")
	}
}
