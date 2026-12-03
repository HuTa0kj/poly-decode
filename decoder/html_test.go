package decoder_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
)

func TestHTMLDecode(t *testing.T) {
	d := &decoder.HTMLDecoder{}
	for _, c := range []struct{ in, want string }{
		{"&lt;b&gt;", "<b>"},
		{"&#39;", "'"},
		{"&#x27;", "'"},
		{"&#X27;", "'"}, // HTML allows uppercase x
		{"&amp;", "&"},
		{"&amp", "&"}, // HTML5 allows the missing semicolon
		{"&nbsp;", "\u00a0"},
		{"&#146;", "’"}, // Windows-1252 mapping for 0x80-0x9F
		{"&#0;", "\uFFFD"},
		{"AT&T", "AT&T"}, // no entity, nothing to do
		{"plain text", "plain text"},
	} {
		decodeOK(t, d, c.in, c.want, c.in != c.want)
	}
}
