package decoder_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
)

func TestBase64Decode(t *testing.T) {
	d := &decoder.Base64Decoder{}
	for _, c := range []struct{ in, want, variant string }{
		{"SGVsbG8=", "Hello", "std"},
		{"SGVsbG8", "Hello", "raw-std"},
		{"QUJD", "ABC", "raw-std"}, // complete quantum without padding
		{"aGVsbG8gd29ybGQ=", "hello world", "std"},
		{"aGVsbG8gd29ybGQ", "hello world", "raw-std"},
		{"-_8", "\xfb\xff", "raw-url"},
		{"AB", "\x00", "raw-std"},
		{"+/8=", "\xfb\xff", "std"},
	} {
		r := d.Decode([]byte(c.in))
		if r.Error != nil {
			t.Fatalf("base64(%q): %v", c.in, r.Error)
		}
		if string(r.Output) != c.want {
			t.Errorf("base64(%q) = %q, want %q", c.in, r.Output, c.want)
		}
		if r.Metadata["variant"] != c.variant {
			t.Errorf("base64(%q) variant = %v, want %q", c.in, r.Metadata["variant"], c.variant)
		}
	}
}

func TestBase64Whitespace(t *testing.T) {
	r := (&decoder.Base64Decoder{}).Decode([]byte("SGVs\nbG8="))
	if r.Error != nil {
		t.Fatalf("base64: %v", r.Error)
	}
	if string(r.Output) != "Hello" {
		t.Errorf("base64 output = %q, want %q", r.Output, "Hello")
	}
	if !hasNote(r, "whitespace") {
		t.Errorf("base64: missing whitespace note, notes = %v", notesOf(r))
	}
	if r.Metadata["variant"] != "std" {
		t.Errorf("base64 variant = %v, want std", r.Metadata["variant"])
	}
}

func TestBase64Errors(t *testing.T) {
	d := &decoder.Base64Decoder{}
	for _, in := range []string{"AB=", "hello!!!", "a-b_c=", "SGVsbG8=="} {
		r := d.Decode([]byte(in))
		if r.Error == nil {
			t.Errorf("base64(%q): expected error", in)
			continue
		}
		if r.Changed || string(r.Output) != in {
			t.Errorf("base64(%q): input modified on error", in)
		}
	}
}
