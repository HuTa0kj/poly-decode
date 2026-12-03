package decoder_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
)

func TestXMLDecode(t *testing.T) {
	d := &decoder.XMLDecoder{}
	for _, c := range []struct{ in, want string }{
		{"&lt;a&gt;&amp;&apos;&quot;", "<a>&'\""},
		{"&#x27;", "'"},
		{"&#39;", "'"},
		{"&#65;", "A"},
		{"&#x1F600;", "\U0001F600"},
		{"&#146;", "\u0092"},         // no Windows-1252 mapping, unlike HTML
		{"&#0;", "\uFFFD"},           // invalid XML character, still decoded
		{"&nbsp;", "&nbsp;"},         // HTML-only entity is not XML
		{"&amp", "&amp"},             // missing semicolon
		{"AT&T", "AT&T"},             // bare ampersand
		{"&#x27", "&#x27"},           // missing semicolon
		{"&#X27;", "&#X27;"},         // uppercase x
		{"&#x110000;", "&#x110000;"}, // out of Unicode range
	} {
		decodeOK(t, d, c.in, c.want, c.in != c.want)
	}
	// Left-as-is entities are counted in the notes.
	decodeNote(t, d, "&nbsp;", "unknown or ill-formed")
	// Replacements are counted in the notes.
	r := (&decoder.XMLDecoder{}).Decode([]byte("&#0;"))
	if !hasNote(r, "U+FFFD") {
		t.Errorf("xml(&#0;): missing replacement note, notes = %v", notesOf(r))
	}
}
