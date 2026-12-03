package runner

import (
	"encoding/json"
	"os"
	"strconv"
	"unicode/utf8"
)

// The JSON payloads written with -j/--json. Every mode emits exactly
// one JSON value on stdout; diagnostics stay on stderr so that piping
// into jq sees nothing but the result.

// jsonDecodeResult is one successful decode in the single and multi
// decoder modes. The output equals the input when Changed is false.
type jsonDecodeResult struct {
	Decoder string   `json:"decoder"`
	Output  string   `json:"output"`
	Changed bool     `json:"changed"`
	Variant string   `json:"variant,omitempty"`
	Binary  bool     `json:"binary,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// jsonDetectResult is one candidate in detect mode, most confident
// first across the array.
type jsonDetectResult struct {
	Encoding   string   `json:"encoding"`
	Confidence float64  `json:"confidence"`
	Evidence   []string `json:"evidence"`
	Output     string   `json:"output"`
}

// jsonCandidateBrief names a candidate the engine considered but did
// not necessarily take.
type jsonCandidateBrief struct {
	Encoding   string  `json:"encoding"`
	Confidence float64 `json:"confidence"`
}

// jsonAutoLayer is one entry of the auto decode path. The root layer
// has no decoder; every other layer names the decoder that produced
// its output.
type jsonAutoLayer struct {
	Depth      int                  `json:"depth"`
	InputBytes int                  `json:"input_bytes"`
	Decoder    string               `json:"decoder,omitempty"`
	Confidence float64              `json:"confidence,omitempty"`
	Candidates []jsonCandidateBrief `json:"candidates,omitempty"`
}

// jsonAutoResult is the auto mode payload: the decode path, the final
// content and the reason exploration stopped, if it did.
type jsonAutoResult struct {
	Path    []jsonAutoLayer `json:"path"`
	Output  string          `json:"output"`
	Stopped string          `json:"stopped,omitempty"`
}

// jsonGraphChain is one distinct terminal content in graph mode with
// the decode chain that reaches it. The chain is empty for untouched
// input.
type jsonGraphChain struct {
	Chain  []string `json:"chain"`
	Output string   `json:"output"`
}

// jsonGraphResult is the graph mode payload.
type jsonGraphResult struct {
	Chains  []jsonGraphChain `json:"chains"`
	Nodes   int              `json:"nodes"`
	Edges   int              `json:"edges"`
	Stopped string           `json:"stopped,omitempty"`
}

// writeJSON writes one JSON value to stdout. HTML escaping is off so
// that decoded quotes and entities stay readable in the output.
func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// printable converts decode output for text and JSON display. Bytes
// that are not valid UTF-8 are escaped with strconv.Quote so that
// terminals and JSON strings stay readable.
func printable(out []byte) string {
	if !utf8.Valid(out) {
		return strconv.Quote(string(out))
	}
	return string(out)
}
