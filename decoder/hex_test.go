package decoder_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
)

func TestHexDecode(t *testing.T) {
	d := &decoder.HexDecoder{}
	for _, c := range []struct{ in, want string }{
		{"68656c6c6f", "hello"},
		{"68656C6C6F", "hello"},
		{"dead-beef", "\xde\xad\xbe\xef"},
		{"0x68 0x65", "he"},
		{"68:65:6c", "hel"},
		{"0x6865", "he"},
		{" 68656c6c6f ", "hello"},
		{"68 65", "he"},
	} {
		decodeOK(t, d, c.in, c.want, c.in != c.want)
	}
	r := d.Decode([]byte("68 65"))
	if r.Metadata["separated"] != true {
		t.Errorf("hex: separated = %v, want true", r.Metadata["separated"])
	}
	r = d.Decode([]byte("6865"))
	if r.Metadata["separated"] != false {
		t.Errorf("hex: separated = %v, want false", r.Metadata["separated"])
	}
	r = d.Decode([]byte("ff"))
	if r.Metadata["binary"] != true {
		t.Errorf("hex: binary flag missing for non-UTF-8 output")
	}
}

func TestHexErrors(t *testing.T) {
	d := &decoder.HexDecoder{}
	for _, in := range []string{"hello", "abc", "68  65", "68 65 -", "68,65,x", "0x"} {
		r := d.Decode([]byte(in))
		if r.Error == nil {
			t.Errorf("hex(%q): expected error", in)
			continue
		}
		if r.Changed || string(r.Output) != in {
			t.Errorf("hex(%q): input modified on error", in)
		}
	}
}

func TestHexEscapeDecode(t *testing.T) {
	d := &decoder.HexEscapeDecoder{}
	for _, c := range []struct{ in, want string }{
		{"\\x68\\x65", "he"},
		{"a\\x41b", "aAb"},
		{"\\x4a", "J"},
		{"\\X41", "A"}, // uppercase x
		{"\\xff", "\xff"},
		{"no escapes", "no escapes"},
	} {
		decodeOK(t, d, c.in, c.want, c.in != c.want)
	}
	r := d.Decode([]byte("\\xff"))
	if r.Metadata["binary"] != true {
		t.Errorf("hex-escape: binary flag missing for non-UTF-8 output")
	}
}

func TestHexEscapeBestEffort(t *testing.T) {
	d := &decoder.HexEscapeDecoder{}
	for _, in := range []string{"\\xzz", "\\x6", "C:\\xtemp"} {
		decodeNote(t, d, in, "malformed")
	}
}
