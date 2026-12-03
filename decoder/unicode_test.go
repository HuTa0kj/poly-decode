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
		{"\\u0000", "\x00"},
		{"no escapes here", "no escapes here"},
		{"中文不是转义", "中文不是转义"}, // UTF-8 content is not an escape format
	} {
		decodeOK(t, d, c.in, c.want, c.in != c.want)
	}
}

func TestUnicodeLoneSurrogates(t *testing.T) {
	d := &decoder.UnicodeDecoder{}
	for _, in := range []string{"\\uD800", "\\uDC00"} {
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
}
