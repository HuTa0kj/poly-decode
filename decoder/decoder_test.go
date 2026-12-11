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
		"dtd-entity",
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

// TestMetaIntCounters verifies the structured counters the detectors
// read instead of matching note text: every soft warning has a
// machine-readable counterpart.
func TestMetaIntCounters(t *testing.T) {
	cases := []struct {
		d    decoder.Decoder
		in   string
		key  string
		want int
	}{
		{&decoder.HexEscapeDecoder{}, "\\xzz\\xff\\xq", "malformed_escapes", 2},
		{&decoder.OctalEscapeDecoder{}, "\\8\\9\\7", "malformed_escapes", 2},
		{&decoder.UnicodeDecoder{}, "\\uZZZZ\\u0041\\u{41", "malformed_escapes", 2},
		{&decoder.UnicodeDecoder{}, "\\uD800\\u{DC00}", "lone_surrogates", 2},
		{&decoder.UTF7Decoder{}, "+AB-+AC-", "ill_formed_sequences", 2},
		{&decoder.XMLDecoder{}, "&nbsp;&nbsp;", "unknown_entities", 2},
	}
	for _, c := range cases {
		r := c.d.Decode([]byte(c.in))
		if got := decoder.MetaInt(r.Metadata, c.key); got != c.want {
			t.Errorf("%s(%q): %s = %d, want %d", c.d.Name(), c.in, c.key, got, c.want)
		}
	}
	if got := decoder.MetaInt(map[string]any{"x": "3"}, "x"); got != 0 {
		t.Errorf("non-int metadata read as %d, want 0", got)
	}
}

// TestDecodersDoNotAmplify guards the engine's derived per-layer
// output limit. The default MaxOutputSize is twice the input limit,
// which only holds if no built-in decoder legitimately grows its
// input beyond that: every decoder except dtd-entity maps input onto
// output one byte onto one or fewer output bytes, so the growth
// probes below stay far under the bound and even pass-through text
// stays at exactly 1:1. dtd-entity is the one amplifier by design —
// it restores fragmented keywords — and is bounded by its own
// document-level expansion budget (see TestDTDEntityDocumentBudget),
// with the engine's MaxOutputSize as the outer guard for it and for
// any future decoder.
func TestDecodersDoNotAmplify(t *testing.T) {
	probes := map[string][]string{
		"url-query":    {"%41%42%43", "a+b%20c%25", "plain text", "%zz"},
		"url-path":     {"%41%42%43", "a%2Fb", "plain text", "%zz"},
		"unicode":      {`\u0041\u0042\u0043`, `\uD83D\uDE00`, `plain \u text`, `\uD800`},
		"html":         {"&#65;&#66;&#67;", "&amp;&lt;&gt;", "plain & text", "&amp"},
		"xml":          {"&#65;&#66;", "&#x41;&#x42;", "&amp;&nbsp;", "plain & text"},
		"hex":          {"41424344", "41 42 43", "zz"},
		"hex-escape":   {`\x41\x42\x43`, `plain \x text`, `\xzz\xff`},
		"octal":        {"101102103104", "101 102 103", "89"},
		"octal-escape": {`\101\102\103`, `plain \1 text`, `\8\9\7`},
		"base64":       {"QUJDREVG", "QUJD REVG", "AB="},
		"utf7":         {"+AGE-", "+AGkAZQIt", "a+b-c", "+AB-"},
	}
	for name, inputs := range probes {
		d, ok := decoder.Default().Get(name)
		if !ok {
			t.Fatalf("decoder %s missing", name)
		}
		for _, in := range inputs {
			r := d.Decode([]byte(in))
			// A failed strict decode reports the input unchanged, which
			// satisfies the bound trivially; the assertion covers both.
			if limit := 2 * len(in); len(r.Output) > limit {
				t.Errorf("%s(%q): output of %d bytes exceeds %d (twice the input)",
					d.Name(), in, len(r.Output), limit)
			}
		}
	}
}
