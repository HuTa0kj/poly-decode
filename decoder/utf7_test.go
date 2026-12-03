package decoder_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
)

func TestUTF7Decode(t *testing.T) {
	d := &decoder.UTF7Decoder{}
	for _, c := range []struct{ in, want string }{
		{"+ADw-script+AD4-", "<script>"},
		{"a+-b", "a+b"}, // "+-" is a literal plus
		{"+AGE-", "a"},
		{"Hello+ACE-", "Hello!"},
		{"+T2BZfQ-", "你好"},
		{"+2D3eAA-", "\U0001F600"},
		{"+A+g-", "Ϩ"}, // "+" inside the run has base64 value 62
		{"+A/A-", "ϰ"}, // "/" inside the run has base64 value 63
		{"+AAA-", "\x00"},
		{"+AGE", "a"}, // implicit termination at end of input
		{"Hi +T2A", "Hi 你"},
	} {
		decodeOK(t, d, c.in, c.want, true)
	}
}

func TestUTF7BestEffort(t *testing.T) {
	d := &decoder.UTF7Decoder{}
	// Ill-formed sequences stay as is and are counted.
	for _, in := range []string{"a+b", "C++", "+b-", "Hi+ mw", "+"} {
		decodeNote(t, d, in, "ill-formed")
	}
	// A lone surrogate decodes to U+FFFD with a note.
	r := d.Decode([]byte("+2AA-"))
	if string(r.Output) != "\uFFFD" {
		t.Errorf("utf7(+2AA-) = %q, want U+FFFD", r.Output)
	}
	if !hasNote(r, "lone surrogates") {
		t.Errorf("utf7(+2AA-): missing lone surrogate note, notes = %v", notesOf(r))
	}
}
