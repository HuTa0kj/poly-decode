package decoder_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
)

func TestOctalDecode(t *testing.T) {
	d := &decoder.OctalDecoder{}
	for _, c := range []struct{ in, want string }{
		{"150145154154157", "hello"},
		{"101102", "AB"},
		{"777", "\x3f\x07"}, // 0o777 overflows a byte: 0o77 then 0o7
		{"555", "\x2d\x05"},
		{" 101 ", "A"},
	} {
		decodeOK(t, d, c.in, c.want, c.in != c.want)
	}
}

func TestOctalErrors(t *testing.T) {
	d := &decoder.OctalDecoder{}
	for _, in := range []string{"hello", "12", "018", "150 145"} {
		r := d.Decode([]byte(in))
		if r.Error == nil {
			t.Errorf("octal(%q): expected error", in)
			continue
		}
		if r.Changed || string(r.Output) != in {
			t.Errorf("octal(%q): input modified on error", in)
		}
	}
}

func TestOctalEscapeDecode(t *testing.T) {
	d := &decoder.OctalEscapeDecoder{}
	for _, c := range []struct{ in, want string }{
		{"\\150\\145\\154\\154\\157", "hello"},
		{"\\101\\102", "AB"},
		{"a\\057b", "a/b"},
		{"\\0", "\x00"},
		{"\\400", " 0"},    // \40 (0o40) then a literal "0"
		{"\\777", "\x3f7"}, // \77 then a literal "7"
		{"plain", "plain"},
	} {
		decodeOK(t, d, c.in, c.want, c.in != c.want)
	}
}

func TestOctalEscapeBestEffort(t *testing.T) {
	d := &decoder.OctalEscapeDecoder{}
	for _, in := range []string{"C:\\Users", "\\8"} {
		decodeNote(t, d, in, "malformed")
	}
}
