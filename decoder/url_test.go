package decoder_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
)

func TestURLQueryDecode(t *testing.T) {
	d := &decoder.URLQueryDecoder{}
	for _, c := range []struct{ in, want string }{
		{"%41%42%43", "ABC"},
		{"a+b%20c", "a b c"},
		{"a+b", "a b"},
		{"a%2Bb", "a+b"},
		{"%2F", "/"},
		{"hello%20world", "hello world"},
		{"plain text", "plain text"},
	} {
		decodeOK(t, d, c.in, c.want, c.in != c.want)
	}
}

func TestURLPathDecode(t *testing.T) {
	d := &decoder.URLPathDecoder{}
	for _, c := range []struct{ in, want string }{
		{"%2B", "+"},
		{"a%2Bb%20c", "a+b c"},
		{"%2F", "/"},
		{"a+b", "a+b"}, // "+" is kept, so nothing changes
		{"plain text", "plain text"},
	} {
		decodeOK(t, d, c.in, c.want, c.in != c.want)
	}
}

func TestURLMalformedEscape(t *testing.T) {
	for _, d := range []decoder.Decoder{&decoder.URLQueryDecoder{}, &decoder.URLPathDecoder{}} {
		r := d.Decode([]byte("100%"))
		if r.Error == nil {
			t.Errorf("%s: expected error for %%-only input", d.Name())
		}
		if r.Changed || string(r.Output) != "100%" {
			t.Errorf("%s: input modified on error", d.Name())
		}
	}
}
