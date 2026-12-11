// Package engine_test holds the tests for the engine package. The
// tests exercise the public API only.
package engine_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
	"github.com/HuTa0kj/poly-decode/detector"
	"github.com/HuTa0kj/poly-decode/engine"
)

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestChainURLTwice(t *testing.T) {
	res := runEngine(t, "%2527")
	if got := res.Decoders(); !equalStrings(got, []string{"url-query", "url-query"}) {
		t.Errorf("decoders = %v, want url-query twice", got)
	}
	if string(res.Output()) != "'" {
		t.Errorf("output = %q, want %q", res.Output(), "'")
	}
	if res.Stopped != "dead-end" {
		t.Errorf("stopped = %q, want dead-end", res.Stopped)
	}
	path := res.Path()
	if len(path) != 3 {
		t.Fatalf("path length = %d, want 3", len(path))
	}
	if string(path[0].Input) != "%2527" {
		t.Errorf("root input = %q, want original preserved", path[0].Input)
	}
}

// TestBase64ThenURL verifies a three-layer chain across formats.
func TestBase64ThenURL(t *testing.T) {
	res := runEngine(t, "JTI1Mjc=")
	if got := res.Decoders(); !equalStrings(got, []string{"base64", "url-query", "url-query"}) {
		t.Errorf("decoders = %v", got)
	}
	if string(res.Output()) != "'" {
		t.Errorf("output = %q, want %q", res.Output(), "'")
	}
}

// TestSinglePathPrefersHighestConfidence verifies that the top
// candidate wins and the not-taken candidates stay recorded.
func TestSinglePathPrefersHighestConfidence(t *testing.T) {
	res := runEngine(t, "&lt;script&gt;")
	if got := res.Decoders(); !equalStrings(got, []string{"html"}) {
		t.Errorf("decoders = %v, want only html chosen", got)
	}
	if string(res.Output()) != "<script>" {
		t.Errorf("output = %q, want %q", res.Output(), "<script>")
	}
	root := res.Root
	if len(root.Candidates) < 2 {
		t.Fatalf("root candidates = %d, want html and xml both recorded", len(root.Candidates))
	}
	if root.Candidates[0].Encoding != "html" || root.Candidates[1].Encoding != "xml" {
		t.Errorf("candidates = %v@%.2f, %v@%.2f, want html before xml",
			root.Candidates[0].Encoding, root.Candidates[0].Confidence,
			root.Candidates[1].Encoding, root.Candidates[1].Confidence)
	}
}

// TestNoProgressKeepsOriginal verifies that plain input and failing
// decodes never replace the original content.
func TestNoProgressKeepsOriginal(t *testing.T) {
	for _, in := range []string{"hello", "100%"} {
		res := runEngine(t, in)
		if len(res.Decoders()) != 0 {
			t.Errorf("%q: decoders = %v, want none", in, res.Decoders())
		}
		if res.Stopped != "dead-end" {
			t.Errorf("%q: stopped = %q, want dead-end", in, res.Stopped)
		}
		if string(res.Output()) != in {
			t.Errorf("%q: output = %q, want original preserved", in, res.Output())
		}
		if string(res.Root.Input) != in {
			t.Errorf("%q: root input = %q, want original", in, res.Root.Input)
		}
	}
}

func runEngine(t *testing.T, input string) *engine.Result {
	t.Helper()
	res, err := engine.New(engine.DefaultConfig()).Run([]byte(input))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res
}

// stubDetector matches everything with a fixed confidence and
// decodes through fn, so a matched detection carries its decode
// output like the built-in detectors do.
type stubDetector struct {
	name string
	fn   func([]byte) []byte
}

func (d *stubDetector) Name() string { return d.name }

func (d *stubDetector) Detect(input []byte) detector.Detection {
	r := (&stubDecoder{name: d.name, fn: d.fn}).Decode(input)
	if r.Error != nil || !r.Changed {
		return detector.Detection{Encoding: d.name}
	}
	return detector.Detection{Encoding: d.name, Matched: true, Confidence: 0.9, Output: r.Output}
}

// stubDecoder always applies fn.
type stubDecoder struct {
	name string
	fn   func([]byte) []byte
}

func (d *stubDecoder) Name() string { return d.name }

func (d *stubDecoder) Decode(input []byte) decoder.Result {
	out := d.fn(input)
	return decoder.Result{Output: out, Changed: !bytes.Equal(out, input), Metadata: map[string]any{}}
}

func appendFn(b []byte) []byte {
	return append(append([]byte(nil), b...), 'x')
}

func swapFn(b []byte) []byte {
	out := append([]byte(nil), b...)
	if len(out) >= 2 {
		out[0], out[1] = out[1], out[0]
	}
	return out
}

func doubleFn(b []byte) []byte {
	return append(append([]byte(nil), b...), b...)
}

func stubEngine(t *testing.T, cfg engine.Config, fn func([]byte) []byte) *engine.Engine {
	t.Helper()
	decReg := decoder.NewRegistry()
	decReg.MustRegister(&stubDecoder{name: "stub", fn: fn})
	detReg := detector.NewRegistry()
	detReg.MustRegister(&stubDetector{name: "stub", fn: fn})
	return engine.NewWithRegistries(cfg, decReg, detReg)
}

// TestLoopDetection verifies that an output repeating an earlier
// input stops the path instead of cycling forever.
func TestLoopDetection(t *testing.T) {
	eng := stubEngine(t, engine.DefaultConfig(), swapFn)
	res, err := eng.Run([]byte("abcd"))
	if err != nil {
		t.Fatal(err)
	}
	// abcd -> bacd -> abcd: the second output repeats the root input.
	if res.Stopped != "loop" {
		t.Errorf("stopped = %q, want loop", res.Stopped)
	}
	if res.Nodes != 2 {
		t.Errorf("nodes = %d, want 2", res.Nodes)
	}
	if string(res.Output()) != "bacd" {
		t.Errorf("output = %q, want %q", res.Output(), "bacd")
	}
}

func TestMaxDepth(t *testing.T) {
	cfg := engine.DefaultConfig()
	cfg.MaxDepth = 3
	eng := stubEngine(t, cfg, appendFn)
	res, err := eng.Run([]byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Stopped != "max-depth" {
		t.Errorf("stopped = %q, want max-depth", res.Stopped)
	}
	if got := res.Decoders(); len(got) != 3 {
		t.Errorf("decoders = %v, want 3 layers", got)
	}
	if res.Nodes != 4 {
		t.Errorf("nodes = %d, want 4", res.Nodes)
	}
}

func TestMaxNodes(t *testing.T) {
	cfg := engine.DefaultConfig()
	cfg.MaxNodes = 3
	eng := stubEngine(t, cfg, appendFn)
	res, err := eng.Run([]byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Stopped != "max-nodes" {
		t.Errorf("stopped = %q, want max-nodes", res.Stopped)
	}
	if res.Nodes != 3 {
		t.Errorf("nodes = %d, want 3", res.Nodes)
	}
}

func TestMaxInputSize(t *testing.T) {
	cfg := engine.DefaultConfig()
	cfg.MaxInputSize = 8
	eng := stubEngine(t, cfg, appendFn)
	if _, err := eng.Run([]byte("123456789")); err == nil {
		t.Error("expected error for oversized input")
	}
}

func TestOutputBudget(t *testing.T) {
	cfg := engine.DefaultConfig()
	cfg.MaxTotalOutput = 10
	eng := stubEngine(t, cfg, doubleFn)
	res, err := eng.Run([]byte("ab"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Stopped != "output-budget" {
		t.Errorf("stopped = %q, want output-budget", res.Stopped)
	}
	if len(res.Output()) != 8 {
		t.Errorf("output size = %d, want 8", len(res.Output()))
	}
}

// TestMaxOutputSize verifies that a single decode output larger than
// the per-layer limit is skipped: the path stays on the original
// input and the trace records the rejection.
func TestMaxOutputSize(t *testing.T) {
	cfg := engine.DefaultConfig()
	cfg.MaxOutputSize = 10
	// The dtd-entity layer expands to 34 bytes: the verbatim
	// declaration plus three expanded copies of the value.
	input := `<!ENTITY a "ABCDE">&a;&a;&a;`
	eng := engine.New(cfg)
	res, err := eng.Run([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Decoders(); len(got) != 0 {
		t.Errorf("decoders = %v, want none: the oversized layer must be skipped", got)
	}
	if res.Stopped != "dead-end" {
		t.Errorf("stopped = %q, want dead-end", res.Stopped)
	}
	if string(res.Output()) != input {
		t.Errorf("output = %q, want original preserved", res.Output())
	}
	if !traceContains(res.Trace, "exceeds the per-layer limit") {
		t.Error("trace does not record the oversized output")
	}

	// The graph engine applies the same limit per candidate.
	gRes, err := engine.NewGraph(cfg).Run([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(gRes.Graph.Edges) != 0 {
		t.Errorf("graph edges = %d, want none: the oversized layer must be skipped", len(gRes.Graph.Edges))
	}
}

// traceContains reports whether any trace entry's detail contains sub.
func traceContains(trace []engine.TraceEntry, sub string) bool {
	for _, tr := range trace {
		if strings.Contains(tr.Detail, sub) {
			return true
		}
	}
	return false
}

// TestMaxOutputSizeDefaults verifies the derivation of the per-layer
// output limit: twice the resolved input limit so no built-in decoder
// is rejected for growing its input, floored for tiny inputs, and an
// explicit value is kept as is.
func TestMaxOutputSizeDefaults(t *testing.T) {
	eng := engine.New(engine.Config{MaxInputSize: 200_000})
	if eng.Config.MaxOutputSize != 400_000 {
		t.Errorf("MaxOutputSize = %d, want twice MaxInputSize", eng.Config.MaxOutputSize)
	}
	eng = engine.New(engine.Config{MaxInputSize: 10})
	if eng.Config.MaxOutputSize != 64<<10 {
		t.Errorf("MaxOutputSize = %d, want the floor for tiny inputs", eng.Config.MaxOutputSize)
	}
	eng = engine.New(engine.Config{MaxOutputSize: 12345})
	if eng.Config.MaxOutputSize != 12345 {
		t.Errorf("MaxOutputSize = %d, want the explicit value kept", eng.Config.MaxOutputSize)
	}
}

func TestTraceToggle(t *testing.T) {
	withTrace := runEngine(t, "%2527")
	if len(withTrace.Trace) == 0 {
		t.Error("trace disabled by default")
	}
	cfg := engine.DefaultConfig()
	cfg.Trace = false
	res, err := engine.New(cfg).Run([]byte("%2527"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Trace) != 0 {
		t.Errorf("trace entries = %d, want none when disabled", len(res.Trace))
	}
}

// explodeDecoder panics when used. Paired with the real detectors it
// verifies that the engine reuses the detection output instead of
// decoding matched candidates a second time.
type explodeDecoder struct{ name string }

func (d *explodeDecoder) Name() string { return d.name }

func (d *explodeDecoder) Decode([]byte) decoder.Result {
	panic("engine decoded a candidate again instead of reusing the detection output")
}

// TestEngineReusesDetectionOutput runs the real detectors against a
// doubly percent-encoded input with unusable decoders registered.
// The detections carry valid outputs, so the chain must decode to
// the end without a single registry decoder invocation.
func TestEngineReusesDetectionOutput(t *testing.T) {
	decReg := decoder.NewRegistry()
	for _, name := range []string{"url-query", "url-path"} {
		decReg.MustRegister(&explodeDecoder{name: name})
	}
	detReg := detector.Default()
	cfg := engine.DefaultConfig()
	eng := engine.NewWithRegistries(cfg, decReg, detReg)
	res, err := eng.Run([]byte("%2527"))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Output()) != "'" {
		t.Errorf("output = %q, want %q", res.Output(), "'")
	}

	gEng := engine.NewGraphWithRegistries(cfg, decReg, detReg)
	gRes, err := gEng.Run([]byte("%2527"))
	if err != nil {
		t.Fatal(err)
	}
	if len(gRes.Terminals) != 1 || string(gRes.Terminals[0].Output) != "'" {
		t.Errorf("graph terminals = %v, want one decoding to %q", gRes.Terminals, "'")
	}
}
