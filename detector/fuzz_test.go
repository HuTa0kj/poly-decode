package detector_test

import (
	"bytes"
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
	"github.com/HuTa0kj/poly-decode/detector"
)

// detectorSeeds covers one matched case per built-in detector, plus
// near misses: plain words, alphabet noise, inputs too short to be
// credible and decodes that succeed but do not change the input.
// The matching seeds drive the asserted branch, the others keep the
// negative path under fuzzing.
var detectorSeeds = []string{
	"hello", "hi", "a",
	"a+b", "%68%69", "aGVsbG8=", "aGVsbG8", "SGVsbG8sIHdvcmxkIQ==",
	"68656c6c6f", "0x68 0x69", "\\x68\\x69", "\\150\\151", "777777",
	"150151", "\\u0068\\u0069", "\\u{68}\\u{69}",
	"+ADw-script+AD4-", "+AGE-", "&amp;&lt;&gt;&#65;", "&#104;&#105;",
	"<?xml version=\"1.0\" encoding=\"UTF-7\"?>+ADwAIQBEAE8AQwBUAFkAUABFACAAcgAgAFsAPAAhAEUATgBUAEkAVABZACAAZQAgAFMAWQBTAFQARQBNACAAIgBmAGkAbABlADoALwAvAC8AZQB0AGMALwBwAGEAcwBzAHcAZAAiAD4AXQA+ADwAcgA+ACYAZQA7ADwALwByAD4-",
	"&lt;&gt;&amp;", "%2%34%31", "\x68\x69", "========", "----",
	"<!ENTITY a \"java.\"><x>&a;</x>", "<!DOCTYPE d [<!ENTITY a \"A\">]>&a;&a;",
	"<!ENTITY x SYSTEM \"file:///etc/passwd\"><r>&x;</r>", "<!ENTITY % p \"P\">&p;",
	"123456", "deadbeef", "helloworld", "AAAAAAAA", "\x00\x01\x02",
}

var (
	// builtinDetectors is the default detector registry, built once.
	builtinDetectors = detector.Default().All()
	// builtinDecoders is the default decoder registry, built once.
	builtinDecoders = decoder.Default()
)

// FuzzDetectors asserts the cross-layer contract the engine relies
// on when it reuses a detection's output instead of decoding again
// (see the documentation of Detection.Output): for every matched
// detection, the paired decoder exists, decoding the input succeeds
// and changes it, and the recorded output matches a fresh decode of
// the same input.
func FuzzDetectors(f *testing.F) {
	for _, s := range detectorSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, dt := range builtinDetectors {
			det := dt.Detect(data)
			if !det.Matched {
				continue
			}
			d, ok := builtinDecoders.Get(det.Encoding)
			if !ok {
				t.Fatalf("%s: matched detection has no paired decoder for %q",
					dt.Name(), det.Encoding)
			}
			r := d.Decode(data)
			if r.Error != nil || !r.Changed {
				t.Fatalf("%s: matched detection with a failing decode", dt.Name())
			}
			if !bytes.Equal(r.Output, det.Output) {
				t.Fatalf("%s: recorded output differs from a fresh decode",
					dt.Name())
			}
		}
	})
}
