package runner_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HuTa0kj/poly-decode/internal/runner"
)

// captureStdout runs fn while capturing everything written to stdout.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	fn()
	os.Stdout = old
	_ = w.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	return buf.String()
}

func newRunner(t *testing.T, input, dec string) *runner.Runner {
	t.Helper()
	r, err := runner.New(&runner.Options{Input: input, Decoder: dec})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

func TestRunSingleDecoder(t *testing.T) {
	r := newRunner(t, "SGVsbG8=", "base64")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "Hello\n" {
		t.Errorf("output = %q, want %q", out, "Hello\n")
	}
}

func TestRunSingleUnchanged(t *testing.T) {
	// An unchanged result is still printed when one decoder was picked.
	r := newRunner(t, "hello", "url-query")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "hello\n" {
		t.Errorf("output = %q, want %q", out, "hello\n")
	}
}

func TestRunAllDecoders(t *testing.T) {
	r := newRunner(t, "%2B", "all")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "url-query: +") || !strings.Contains(out, "url-path: +") {
		t.Errorf("output = %q, want both url decoders labeled", out)
	}
}

func TestRunDecoderList(t *testing.T) {
	r := newRunner(t, "%2B", "url-path, base64")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "url-path: +") {
		t.Errorf("output = %q, want url-path labeled", out)
	}
}

func TestRunStdinInput(t *testing.T) {
	// With no -i the payload is read from stdin.
	old := os.Stdin
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdin = pr
	defer func() { os.Stdin = old }()
	if _, err := pw.WriteString("SGVsbG8="); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	run := newRunner(t, "", "base64")
	out := captureStdout(t, func() {
		if err := run.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "Hello\n" {
		t.Errorf("output = %q, want %q", out, "Hello\n")
	}
}

func TestRunFileInput(t *testing.T) {
	// A value that names an existing file is read from disk.
	path := filepath.Join(t.TempDir(), "payload.txt")
	if err := os.WriteFile(path, []byte("SGVsbG8="), 0o600); err != nil {
		t.Fatal(err)
	}
	r := newRunner(t, path, "base64")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "Hello\n" {
		t.Errorf("output = %q, want %q", out, "Hello\n")
	}
}

func TestInputDirectory(t *testing.T) {
	_, err := runner.New(&runner.Options{Input: t.TempDir(), Decoder: "base64"})
	if err == nil {
		t.Error("expected error for directory input")
	}
}

func TestRunVersion(t *testing.T) {
	// -version needs no payload: it must not read stdin and prints a
	// single line.
	r, err := runner.New(&runner.Options{Version: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.HasPrefix(out, "polydecode ") || !strings.HasSuffix(out, "\n") {
		t.Errorf("output = %q, want the version line", out)
	}
}

func TestInputSource(t *testing.T) {
	// A value that does not name a file is literal text.
	r, err := runner.New(&runner.Options{Input: "%2527", Decoder: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Source != "string" {
		t.Errorf("source = %q, want string", r.Source)
	}
	// An existing file is read from disk.
	path := filepath.Join(t.TempDir(), "payload.txt")
	if err := os.WriteFile(path, []byte("SGVsbG8="), 0o600); err != nil {
		t.Fatal(err)
	}
	rf, err := runner.New(&runner.Options{Input: path, Decoder: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	if rf.Source != "file" {
		t.Errorf("source = %q, want file", rf.Source)
	}
}

func TestRunSingleError(t *testing.T) {
	r := newRunner(t, "100%", "url-query")
	if err := r.Run(); err == nil {
		t.Error("expected error for malformed percent escape")
	}
}

func TestRunUnknownDecoder(t *testing.T) {
	r := newRunner(t, "hello", "nope")
	if err := r.Run(); err == nil {
		t.Error("expected error for unknown decoder name")
	}
}

func TestRunDetect(t *testing.T) {
	r := newRunner(t, "%2527", "detect")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "url-query") || !strings.Contains(out, "url-path") {
		t.Errorf("output = %q, want both url detections", out)
	}
	if !strings.Contains(out, "confidence=0.80") {
		t.Errorf("output = %q, want confidence 0.80 line", out)
	}
	if !strings.Contains(out, "decoded: %27") {
		t.Errorf("output = %q, want decoded content line", out)
	}
}

func TestRunDetectNoCandidates(t *testing.T) {
	r := newRunner(t, "plain text", "detect")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "" {
		t.Errorf("output = %q, want empty stdout when nothing matches", out)
	}
}

func TestRunAuto(t *testing.T) {
	r := newRunner(t, "%2527", "auto")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "'\n" {
		t.Errorf("output = %q, want final content %q", out, "'\n")
	}
	// Captured stdout is a pipe, so the highlight must stay off.
	if strings.Contains(out, "\x1b") {
		t.Errorf("piped auto output contains escape codes: %q", out)
	}
}

func TestRunAutoNoProgress(t *testing.T) {
	r := newRunner(t, "hello", "auto")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "hello\n" {
		t.Errorf("output = %q, want original content %q", out, "hello\n")
	}
}

func TestRunAutoMaxNodesBudget(t *testing.T) {
	// A max-nodes budget of 2 allows only the root plus one decode
	// layer; the chain then reports max-nodes as the stop reason.
	r := newRunner(t, "%2527", "auto")
	r.Options.JSON = true
	r.Options.MaxNodes = 2
	var res map[string]any
	if err := json.Unmarshal(captureJSON(t, r.Run), &res); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	path, _ := res["path"].([]any)
	if len(path) != 2 {
		t.Errorf("path = %d layers, want 2 (root plus one decode)", len(path))
	}
	if res["stopped"] != "max-nodes" {
		t.Errorf("stopped = %v, want max-nodes", res["stopped"])
	}
	if res["output"] != "%27" {
		t.Errorf("output = %v, want the single decoded layer", res["output"])
	}
}

func TestRunAutoOutputBudget(t *testing.T) {
	// A cumulative output budget of 3 bytes is consumed by the first
	// decoded layer and exploration stops with output-budget.
	r := newRunner(t, "%2527", "auto")
	r.Options.JSON = true
	r.Options.MaxTotalOutput = 3
	var res map[string]any
	if err := json.Unmarshal(captureJSON(t, r.Run), &res); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	path, _ := res["path"].([]any)
	if len(path) != 2 {
		t.Errorf("path = %d layers, want 2 (root plus one decode)", len(path))
	}
	if res["stopped"] != "output-budget" {
		t.Errorf("stopped = %v, want output-budget", res["stopped"])
	}
}

func TestRunInputOverBudget(t *testing.T) {
	// The input size budget rejects the payload before any decoding,
	// in both engine modes.
	for _, mode := range []string{"auto", "graph"} {
		r := newRunner(t, "%2527", mode)
		r.Options.MaxInputSize = 4
		if err := r.Run(); err == nil {
			t.Errorf("%s: expected error for input over the size budget", mode)
		}
	}
}

func TestRunGraph(t *testing.T) {
	// The default graph view lists every chain per output: url-query
	// and url-path decode each layer, so four chains reach the same
	// content.
	r := newRunner(t, "%2527", "graph")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "[2 layers, 4 paths] url-query · 0.80 → url-query · 0.95") {
		t.Errorf("output = %q, want the shortest chain with the path count", out)
	}
	if !strings.Contains(out, "alt: url-query · 0.80 → url-path · 0.95") ||
		!strings.Contains(out, "alt: url-path · 0.80 → url-query · 0.95") ||
		!strings.Contains(out, "alt: url-path · 0.80 → url-path · 0.95") {
		t.Errorf("output = %q, want the three alternate chains", out)
	}
	if strings.Contains(out, "paths capped") {
		t.Errorf("output = %q, want no truncation note at four paths", out)
	}
}

func TestRunGraphTree(t *testing.T) {
	// --tree draws the graph from the root. url-query and url-path
	// decode each layer, so node 2 and node 3 each carry two incoming
	// edges and later arrivals reference the drawn node.
	r := newRunner(t, "%2527", "graph")
	r.Options.Tree = true
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	for _, want := range []string{
		"%2527  (input)",
		"├── url-query · 0.80 → %27",
		"│   ├── url-query · 0.95 → '",
		"│   └── url-path · 0.95 → '  (= 3)",
		"└── url-path · 0.80 → %27  (= 2)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q misses the tree line %q", out, want)
		}
	}
}

func TestRunGraphNoDecode(t *testing.T) {
	// Nothing decodes: the default view reports the untouched root as
	// a zero-layer entry, --tree shows it as the root line.
	r := newRunner(t, "hello", "graph")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "[0 layers] (no decode)") || !strings.Contains(out, "hello") {
		t.Errorf("output = %q, want the untouched root report", out)
	}

	r.Options.Tree = true
	out = captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "hello  (input, no decode)") {
		t.Errorf("output = %q, want the untouched root tree line", out)
	}
}

func TestRunBinaryOutput(t *testing.T) {
	r := newRunner(t, "\\xff", "hex-escape")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if out != "\"\\xff\"\n" {
		t.Errorf("output = %q, want escaped binary %q", out, "\"\\xff\"\n")
	}
}

// captureJSON runs fn while capturing stdout and decodes it as JSON.
func captureJSON(t *testing.T, fn func() error) json.RawMessage {
	t.Helper()
	raw := json.RawMessage(captureStdout(t, func() {
		if err := fn(); err != nil {
			t.Errorf("Run: %v", err)
		}
	}))
	if len(raw) == 0 {
		t.Fatal("expected JSON on stdout, got nothing")
	}
	return raw
}

func TestRunJSONSingleDecoder(t *testing.T) {
	r := newRunner(t, "SGVsbG8=", "base64")
	r.Options.JSON = true
	var results []map[string]any
	if err := json.Unmarshal(captureJSON(t, r.Run), &results); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	if results[0]["decoder"] != "base64" || results[0]["output"] != "Hello" || results[0]["changed"] != true {
		t.Errorf("result = %v, want base64/Hello/changed", results[0])
	}
}

func TestRunJSONMultiUnchangedSkipped(t *testing.T) {
	// Multi mode reports only decoders that changed something.
	r := newRunner(t, "%2B", "all")
	r.Options.JSON = true
	var results []map[string]any
	if err := json.Unmarshal(captureJSON(t, r.Run), &results); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if len(results) == 0 {
		t.Fatal("expected at least one changed result")
	}
	for _, res := range results {
		if res["changed"] != true {
			t.Errorf("unchanged result leaked: %v", res)
		}
	}
}

func TestRunJSONDetect(t *testing.T) {
	r := newRunner(t, "%2527", "detect")
	r.Options.JSON = true
	var results []map[string]any
	if err := json.Unmarshal(captureJSON(t, r.Run), &results); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if len(results) < 2 {
		t.Fatalf("got %d candidates, want at least 2", len(results))
	}
	if results[0]["encoding"] != "url-query" {
		t.Errorf("first candidate = %v, want url-query on top", results[0])
	}
	for _, res := range results {
		if _, ok := res["evidence"].([]any); !ok {
			t.Errorf("candidate %v has no evidence array", res["encoding"])
		}
	}
}

func TestRunJSONDetectNoCandidates(t *testing.T) {
	r := newRunner(t, "plain text", "detect")
	r.Options.JSON = true
	var results []map[string]any
	if err := json.Unmarshal(captureJSON(t, r.Run), &results); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("got %d candidates, want an empty array", len(results))
	}
}

func TestRunJSONAuto(t *testing.T) {
	r := newRunner(t, "%2527", "auto")
	r.Options.JSON = true
	var res map[string]any
	if err := json.Unmarshal(captureJSON(t, r.Run), &res); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if res["output"] != "'" {
		t.Errorf("output = %v, want %q", res["output"], "'")
	}
	path, ok := res["path"].([]any)
	if !ok || len(path) < 2 {
		t.Fatalf("path = %v, want at least root and one layer", res["path"])
	}
	root := path[0].(map[string]any)
	if root["decoder"] != nil {
		t.Errorf("root decoder = %v, want absent", root["decoder"])
	}
	if _, ok := root["candidates"].([]any); !ok {
		t.Errorf("root candidates missing: %v", root)
	}
	last := path[len(path)-1].(map[string]any)
	if last["decoder"] == "" {
		t.Errorf("final layer has no decoder: %v", last)
	}
}

func TestRunJSONGraph(t *testing.T) {
	r := newRunner(t, "%2527", "graph")
	r.Options.JSON = true
	var res map[string]any
	if err := json.Unmarshal(captureJSON(t, r.Run), &res); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	chains, ok := res["chains"].([]any)
	if !ok || len(chains) == 0 {
		t.Fatalf("chains missing: %v", res)
	}
	first := chains[0].(map[string]any)
	paths, ok := first["paths"].([]any)
	if !ok || len(paths) != 4 {
		t.Fatalf("paths = %v, want the four query/path combinations", first["paths"])
	}
	shortest := paths[0].([]any)
	if len(shortest) != 2 || shortest[0] != "url-query" || shortest[1] != "url-query" {
		t.Errorf("shortest path = %v, want two url-query steps", shortest)
	}
	if _, ok := first["paths_truncated"]; ok {
		t.Errorf("paths_truncated present at four paths: %v", first)
	}
	if first["output"] != "'" {
		t.Errorf("output = %v, want %q", first["output"], "'")
	}
	if _, ok := res["nodes"].(float64); !ok {
		t.Errorf("nodes missing: %v", res)
	}
	// The full graph rides along for programmatic rendering: nodes
	// with identity and depth, edges with decoder and confidence.
	graph, ok := res["graph"].(map[string]any)
	if !ok {
		t.Fatalf("graph missing: %v", res)
	}
	nodes, ok := graph["nodes"].([]any)
	if !ok || len(nodes) != 3 {
		t.Fatalf("graph nodes = %v, want the root, shared and terminal nodes", graph["nodes"])
	}
	root := nodes[0].(map[string]any)
	if root["id"].(float64) != 1 || root["hash"] == "" || root["decoder"] != nil {
		t.Errorf("root node = %v, want id 1, a content hash and no decoder", root)
	}
	edges, ok := graph["edges"].([]any)
	if !ok || len(edges) != 4 {
		t.Fatalf("graph edges = %v, want the four url combinations", graph["edges"])
	}
	edge := edges[0].(map[string]any)
	if edge["from"].(float64) != 1 || edge["decoder"] != "url-query" || edge["confidence"].(float64) != 0.80 {
		t.Errorf("first edge = %v, want 1 -> 2 via url-query at 0.80", edge)
	}
}

func TestRunDetectTextTruncates(t *testing.T) {
	// Terminal output caps decoded content; JSON keeps everything.
	long := strings.ToUpper(hex.EncodeToString([]byte(strings.Repeat("A", 2000))))
	r := newRunner(t, long, "detect")
	out := captureStdout(t, func() {
		if err := r.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "truncated, showing 1024 of 2000 bytes") {
		t.Errorf("output not truncated: %d bytes stdout", len(out))
	}
	if len(out) > 4096 {
		t.Errorf("stdout = %d bytes, want a few KB at most", len(out))
	}

	rj := &runner.Options{Input: long, Decoder: "detect", JSON: true}
	full, err := runner.New(rj)
	if err != nil {
		t.Fatal(err)
	}
	jsonOut := captureStdout(t, func() {
		if err := full.Run(); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !strings.Contains(jsonOut, strings.Repeat("A", 2000)) {
		t.Errorf("JSON output lost content: %d bytes", len(jsonOut))
	}
}

func TestRunJSONBinaryOutput(t *testing.T) {
	// Non-UTF-8 output is escaped like in text mode and stays a string.
	r := newRunner(t, "\\xff", "hex-escape")
	r.Options.JSON = true
	var results []map[string]any
	if err := json.Unmarshal(captureJSON(t, r.Run), &results); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if results[0]["output"] != "\"\\xff\"" {
		t.Errorf("output = %v, want escaped binary", results[0]["output"])
	}
	if results[0]["binary"] != true {
		t.Errorf("binary flag missing: %v", results[0])
	}
}
