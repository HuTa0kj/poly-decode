// Package decoder_test holds the tests for the decoder package. The
// tests exercise the public API only, the same surface an external
// user of the library sees.
package decoder_test

import (
	"strings"
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
)

func TestDefaultRegistry(t *testing.T) {
	reg := decoder.Default()
	want := []string{
		"url-query", "url-path", "unicode", "html", "xml",
		"hex", "hex-escape", "octal", "octal-escape", "base64", "utf7",
	}
	all := reg.All()
	if len(all) != len(want) {
		t.Fatalf("registry has %d decoders, want %d", len(all), len(want))
	}
	for i, d := range all {
		if d.Name() != want[i] {
			t.Errorf("decoder %d = %q, want %q", i, d.Name(), want[i])
		}
	}
	if _, ok := reg.Get("url-query"); !ok {
		t.Error("Get(url-query) not found")
	}
	if _, ok := reg.Get("nope"); ok {
		t.Error("Get(nope) unexpectedly found")
	}
}

func TestRegistryRules(t *testing.T) {
	reg := decoder.NewRegistry()
	if err := reg.Register(&decoder.URLQueryDecoder{}); err != nil {
		t.Fatalf("first register: %v", err)
	}
	if err := reg.Register(&decoder.URLQueryDecoder{}); err == nil {
		t.Error("duplicate register accepted")
	}
	if err := reg.Register(nil); err == nil {
		t.Error("nil register accepted")
	}
}

// TestEmptyInputConvention verifies that an empty input decodes to
// itself without errors for every built-in decoder.
func TestEmptyInputConvention(t *testing.T) {
	for _, d := range decoder.Default().All() {
		r := d.Decode(nil)
		if r.Error != nil {
			t.Errorf("%s: error on empty input: %v", d.Name(), r.Error)
		}
		if r.Changed {
			t.Errorf("%s: empty input reported as changed", d.Name())
		}
		if len(r.Output) != 0 {
			t.Errorf("%s: empty input produced output %q", d.Name(), r.Output)
		}
	}
}

// TestErrorConvention verifies that a failed strict decode leaves the
// input untouched.
func TestErrorConvention(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"url-query", "100%"},
		{"url-path", "100%"},
		{"hex", "hello"},
		{"octal", "hello"},
		{"base64", "AB="},
	}
	for _, c := range cases {
		d, ok := decoder.Default().Get(c.name)
		if !ok {
			t.Fatalf("decoder %s missing", c.name)
		}
		r := d.Decode([]byte(c.input))
		if r.Error == nil {
			t.Errorf("%s: expected error for %q", c.name, c.input)
		}
		if r.Changed {
			t.Errorf("%s: changed=true on error", c.name)
		}
		if string(r.Output) != c.input {
			t.Errorf("%s: output modified on error: %q", c.name, r.Output)
		}
	}
}

// decodeOK asserts that decoding succeeds and produces exactly the
// wanted output and changed flag.
func decodeOK(t *testing.T, d decoder.Decoder, input, want string, wantChanged bool) {
	t.Helper()
	r := d.Decode([]byte(input))
	if r.Error != nil {
		t.Fatalf("%s(%q): unexpected error: %v", d.Name(), input, r.Error)
	}
	if string(r.Output) != want {
		t.Errorf("%s(%q): output = %q, want %q", d.Name(), input, r.Output, want)
	}
	if r.Changed != wantChanged {
		t.Errorf("%s(%q): changed = %v, want %v", d.Name(), input, r.Changed, wantChanged)
	}
}

// decodeNote asserts that the input is kept as is and a note matching
// sub is recorded, without an error.
func decodeNote(t *testing.T, d decoder.Decoder, input, sub string) {
	t.Helper()
	r := d.Decode([]byte(input))
	if r.Error != nil {
		t.Fatalf("%s(%q): unexpected error: %v", d.Name(), input, r.Error)
	}
	if string(r.Output) != input {
		t.Errorf("%s(%q): output = %q, want unchanged input", d.Name(), input, r.Output)
	}
	if !hasNote(r, sub) {
		t.Errorf("%s(%q): no note containing %q, notes = %v", d.Name(), input, sub, notesOf(r))
	}
}

func notesOf(r decoder.Result) []string {
	notes, _ := r.Metadata["notes"].([]string)
	return notes
}

func hasNote(r decoder.Result, sub string) bool {
	for _, n := range notesOf(r) {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}
