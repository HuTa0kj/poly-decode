package decoder_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
)

// weblogicDTDFragment is the shape the fragmentation technique ships
// in the wild: the DOCTYPE internal subset declares the pieces under
// single-letter names, so no attack keyword is ever contiguous in the
// raw text.
const weblogicDTDFragment = `<!DOCTYPE x [<!ENTITY a "java."><!ENTITY b "lang.">]><object class="&a;&b;Runtime" method="getRuntime"/>`

func TestDTDEntityDecode(t *testing.T) {
	d := &decoder.DTDEntityDecoder{}
	for _, c := range []struct{ in, want string }{
		// The WebLogic fragmentation form: single-letter names.
		{weblogicDTDFragment,
			`<!DOCTYPE x [<!ENTITY a "java."><!ENTITY b "lang.">]><object class="java.lang.Runtime" method="getRuntime"/>`},
		// Chained declarations expand recursively.
		{`<!DOCTYPE d [<!ENTITY a "&b;"><!ENTITY b "B">]><x>&a;</x>`,
			`<!DOCTYPE d [<!ENTITY a "&b;"><!ENTITY b "B">]><x>B</x>`},
		// Single-quoted values.
		{`<!ENTITY a 'x'><y>&a;</y>`, `<!ENTITY a 'x'><y>x</y>`},
		// Adjacent references.
		{`<!ENTITY a "A"><!ENTITY b "B">&a;&b;`, `<!ENTITY a "A"><!ENTITY b "B">AB`},
		// Undeclared, predefined and numeric references pass through
		// for the XML layer.
		{`<!ENTITY a "A">&a;&nope;&amp;&#65;`, `<!ENTITY a "A">A&nope;&amp;&#65;`},
		// The keyword is case sensitive and requires whitespace.
		{`<!entity a "A">&a;`, `<!entity a "A">&a;`},
		{`<!ENTITYa "A">&a;`, `<!ENTITYa "A">&a;`},
		// Parameter entities are out of scope.
		{`<!ENTITY % p "P">&p;`, `<!ENTITY % p "P">&p;`},
	} {
		decodeOK(t, d, c.in, c.want, c.in != c.want)
	}
}

func TestDTDEntityCDATA(t *testing.T) {
	d := &decoder.DTDEntityDecoder{}
	decodeOK(t, d,
		`<!ENTITY a "X"><x><![CDATA[&a;]]></x><y>&a;</y>`,
		`<!ENTITY a "X"><x><![CDATA[&a;]]></x><y>X</y>`, true)
	// Unterminated CDATA runs to the end of the input.
	decodeOK(t, d,
		`<!ENTITY a "X"><y>&a;</y><![CDATA[&a;`,
		`<!ENTITY a "X"><y>X</y><![CDATA[&a;`, true)
}

func TestDTDEntityCycle(t *testing.T) {
	d := &decoder.DTDEntityDecoder{}
	// The self reference is left as is, so the output matches the
	// input byte for byte.
	decodeNote(t, d, `<!ENTITY a "&a;"><x>&a;</x>`, "circular entity references")
	// Indirect cycle through two declarations.
	decodeNote(t, d, `<!DOCTYPE d [<!ENTITY a "&b;"><!ENTITY b "&a;">]>&a;`,
		"circular entity references")
}

func TestDTDEntityExternal(t *testing.T) {
	d := &decoder.DTDEntityDecoder{}
	decodeNote(t, d,
		`<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>`,
		"external entity declarations not resolved")
	decodeNote(t, d,
		`<!DOCTYPE r [<!ENTITY x PUBLIC "-//x//y" "http://a/">]><r>&x;</r>`,
		"external entity declarations not resolved")
}

func TestDTDEntityDepthCap(t *testing.T) {
	d := &decoder.DTDEntityDecoder{}
	var decls strings.Builder
	for i := 0; i < 17; i++ {
		fmt.Fprintf(&decls, `<!ENTITY a%d "&a%d;">`, i, i+1)
	}
	decls.WriteString(`<!ENTITY a17 "END">`)
	input := decls.String() + "&a0;"
	r := d.Decode([]byte(input))
	if r.Error != nil {
		t.Fatalf("unexpected error: %v", r.Error)
	}
	// The chain expands through the depth cap and stops there: the
	// output ends with the literal reference at the cutoff, and the
	// value behind it never appears outside the verbatim declaration.
	out := string(r.Output)
	if !strings.HasSuffix(out, "&a16;") {
		t.Errorf("depth cap cutoff wrong, output ends with: %q", lastBytes(out, 32))
	}
	if strings.Count(out, "END") != 1 {
		t.Errorf("value behind the cap leaked into the output")
	}
	if !hasNote(r, "depth or output cap") {
		t.Errorf("missing cap note, notes = %v", notesOf(r))
	}
}

func TestDTDEntityBudget(t *testing.T) {
	d := &decoder.DTDEntityDecoder{}
	big := strings.Repeat("A", 600_000)
	decl := `<!ENTITY big "` + big + `"><!ENTITY a "&big;&big;&big;">`
	r := d.Decode([]byte(decl + "&a;"))
	if r.Error != nil {
		t.Fatalf("unexpected error: %v", r.Error)
	}
	// One megabyte of budget fits two copies of the 600 KB value; the
	// third reference is left as is. The declaration itself keeps its
	// value verbatim, which accounts for the third copy in the count.
	out := string(r.Output)
	if got := strings.Count(out, big); got != 3 {
		t.Errorf("got %d copies of the big value, want 3 (declaration + 2 expanded)", got)
	}
	if want := decl + big + big + "&big;"; out != want {
		t.Errorf("output deviates from the expected shape: len = %d, want %d", len(out), len(want))
	}
	if !hasNote(r, "depth or output cap") {
		t.Errorf("missing cap note, notes = %v", notesOf(r))
	}
}

// TestDTDEntityDocumentBudget stresses the shared document budget
// with one value referenced many times. A per-reference budget alone
// would copy the value once per reference, so 1000 references
// multiply the output 1000 times; the document budget stops the
// growth at the shared cap and leaves the remaining references as is.
func TestDTDEntityDocumentBudget(t *testing.T) {
	d := &decoder.DTDEntityDecoder{}
	// The value is half the one megabyte budget, so exactly two
	// references expand before the pool runs dry and the counts are
	// exact.
	big := strings.Repeat("B", 512<<10)
	decl := `<!ENTITY big "` + big + `">`
	var refs strings.Builder
	for i := 0; i < 1000; i++ {
		refs.WriteString("&big;")
	}
	input := decl + refs.String()
	r := d.Decode([]byte(input))
	if r.Error != nil {
		t.Fatalf("unexpected error: %v", r.Error)
	}
	out := string(r.Output)
	// The declaration keeps its value verbatim, which accounts for the
	// third copy in the count.
	if got := strings.Count(out, big); got != 3 {
		t.Errorf("got %d copies of the value, want 3 (declaration + 2 expanded)", got)
	}
	if got := strings.Count(out, "&big;"); got != 998 {
		t.Errorf("got %d references left as is, want 998", got)
	}
	if got := decoder.MetaInt(r.Metadata, "entities_resolved"); got != 2 {
		t.Errorf("entities_resolved = %d, want 2", got)
	}
	if !hasNote(r, "depth or output cap") {
		t.Errorf("missing cap note, notes = %v", notesOf(r))
	}
	// Expansion never exceeds the document budget: the left-as-is
	// references keep their own bytes, so the output grows by at most
	// 1 MiB over the input.
	if grew := len(out) - len(input); grew > 1<<20 {
		t.Errorf("output grew %d bytes over the input, want at most %d", grew, 1<<20)
	}
}

// lastBytes returns the final n bytes of s, for error messages about
// oversized outputs.
func lastBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func TestDTDEntityMetaInt(t *testing.T) {
	d := &decoder.DTDEntityDecoder{}
	r := d.Decode([]byte(weblogicDTDFragment))
	if got := decoder.MetaInt(r.Metadata, "declarations"); got != 2 {
		t.Errorf("declarations = %d, want 2", got)
	}
	if got := decoder.MetaInt(r.Metadata, "entities_resolved"); got != 2 {
		t.Errorf("entities_resolved = %d, want 2", got)
	}
	r = d.Decode([]byte(`<!ENTITY x SYSTEM "f">`))
	if got := decoder.MetaInt(r.Metadata, "external_declarations"); got != 1 {
		t.Errorf("external_declarations = %d, want 1", got)
	}
}
