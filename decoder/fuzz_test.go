package decoder_test

import (
	"bytes"
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
)

// fuzzSeeds covers the branch boundaries of every built-in decoder:
// escape sequences cut off at the very end of the input, runs of
// maximal and over-long length, lone surrogates and out-of-range
// code points, hex separators and 0x prefixes at odd positions,
// Base64 padding and alphabet switching, empty and whitespace-only
// inputs, invalid UTF-8, and a few payloads from the tool's domain.
// Without them the first fuzzing minutes would be spent
// rediscovering what the unit tests already cover.
var fuzzSeeds = []string{
	// Empty and whitespace-only inputs.
	"", " ", "\t\r\n", "    ",
	// Percent-encoding, including truncations.
	"%41", "%", "%2", "%A1", "%zz", "%%%%", "a+b", "%2%34%31",
	"%25%34%31",
	// UTF-7 shifted sequences, including runs at the buffer end.
	"+IKM-", "+-", "+", "+A", "+ADw-", "+ADw-script+AD4-", "+///",
	"+\x01", "+A=",
	// \uXXXX and ES6 \u{...} escapes, truncated and over-long.
	"\\u0041", "\\u", "\\u0", "\\u0041\\u", "\\uD83D\\uDE00",
	"\\uD800", "\\uDC00", "\\uD800\\u0041", "\\u{41}", "\\u{}",
	"\\u{", "\\u{0}", "\\u{10FFFF}", "\\u{110000}", "\\u{FFFFFFF}",
	"\\u{0000001}", "\\u}", "\\\\u0041",
	// \xNN escapes.
	"\\x41", "\\x", "\\x4", "\\xZZ", "\\X41", "\\xff", "\\\\x41",
	// XML entities, numeric and named, valid and ill-formed.
	"&amp;", "&lt;", "&#65;", "&#x41;", "&#x41", "&#", "&#x", "&#0;",
	"&#1114112;", "&#1114113;", "&#x110000", "&am", "&a;", "&&&",
	// DTD entity declarations and references, chains, cycles, external.
	"<!ENTITY a \"java.\"><x>&a;&a;</x>", "<!DOCTYPE d [<!ENTITY a \"&b;\"><!ENTITY b \"B\">]>&a;",
	"<!ENTITY a \"&a;\"><x>&a;</x>", "<!ENTITY x SYSTEM \"file:///etc/passwd\"><r>&x;</r>",
	"<!ENTITY a 'x'><y>&a;</y>", "<![CDATA[&a;]]>&a;", "<!ENTITY a \"", "&a", "&nope;",
	// Hexadecimal byte strings: separators and 0x prefixes.
	"68656c6c6f", "0x41", "0X4142", "41 42", "41:42:43", "41-42-43",
	"41,42", "0x", "0x0x", "ab0x", " 41 ", "-41", "41-", "0x41 0x42",
	"aBcD",
	// Octal digits and backslash octal escapes.
	"777777", "150151", "\\777", "\\7777", "\\1", "\\12", "\\123",
	"\\8", "\\\\", "\\777\\777",
	// Base64: padding, raw form, alphabets, whitespace.
	"aGVsbG8=", "aGVsbG8", "SGVsbG8sIHdvcmxkIQ==", "SGVsbG8sIHdvcmxkIQ",
	"-_8", "+/8", "====", "=", "AAAAA=", "AAAA AAAAA",
	// Invalid UTF-8 and binary content.
	"\x80\x81\xff", "\xc3\x28", "\xc0\x80", "\xf4\x90\x80\x80",
	"\x00\x01\x02", "\xff\xfe\xfd\xfc",
	// Multi-byte text passes through unchanged.
	"你好", "\xc3\xa9",
	// Payloads from the tool's domain.
	"<script>alert(1)</script>", "1' OR '1'='1", "../../etc/passwd",
}

// builtins is the default registry, built once and shared by every
// fuzz iteration.
var builtins = decoder.Default().All()

// FuzzDecoders runs every built-in decoder over arbitrary input and
// asserts the invariants of the Result contract:
//
//   - decoding never panics, whatever the input;
//   - a failed decode leaves the input unchanged and reports
//     Changed false;
//   - the Changed flag agrees with the output bytes: it is true
//     exactly when Output differs from the input;
//   - decoders are stateless, so decoding the same input twice
//     yields the same result.
//
// The target runs all built-in decoders in one loop. The fuzzing
// engine reports one failing input per run, which does not name the
// decoder at fault; re-running the failing input decoder by decoder
// identifies it.
func FuzzDecoders(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, d := range builtins {
			r1 := d.Decode(data)
			if r1.Error != nil && (r1.Changed || !bytes.Equal(r1.Output, data)) {
				t.Fatalf("%s: Error set but Output changed", d.Name())
			}
			if r1.Changed == bytes.Equal(r1.Output, data) {
				t.Fatalf("%s: Changed %v disagrees with the output bytes",
					d.Name(), r1.Changed)
			}
			r2 := d.Decode(data)
			if !bytes.Equal(r1.Output, r2.Output) || r1.Changed != r2.Changed ||
				(r1.Error == nil) != (r2.Error == nil) {
				t.Fatalf("%s: decoding %q is not deterministic", d.Name(), data)
			}
		}
	})
}
