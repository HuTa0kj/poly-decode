package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"unicode/utf8"

	"github.com/HuTa0kj/poly-decode/engine"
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
// every decode chain that reaches it, shortest first. Parallel edges
// that name different decoders produce separate chains. The paths are
// empty for untouched input; PathsTruncated marks a list capped at
// maxPaths.
type jsonGraphChain struct {
	Paths          [][]string `json:"paths"`
	Output         string     `json:"output"`
	PathsTruncated bool       `json:"paths_truncated,omitempty"`
}

// jsonGraphNode is one content node of the exploration graph. The
// root has no decoder; Stop names the reason a node produced no
// outgoing edges.
type jsonGraphNode struct {
	ID      int    `json:"id"`
	Depth   int    `json:"depth"`
	Decoder string `json:"decoder,omitempty"`
	Hash    string `json:"hash"`
	Stop    string `json:"stop,omitempty"`
}

// jsonGraphEdge is one decode step between two nodes, with the
// confidence recorded for the step.
type jsonGraphEdge struct {
	From       int     `json:"from"`
	To         int     `json:"to"`
	Decoder    string  `json:"decoder"`
	Confidence float64 `json:"confidence"`
}

// jsonGraphData is the full exploration graph, so tooling can render
// or diff it instead of just reading chains.
type jsonGraphData struct {
	Nodes []jsonGraphNode `json:"nodes"`
	Edges []jsonGraphEdge `json:"edges"`
}

// jsonGraphResult is the graph mode payload.
type jsonGraphResult struct {
	Chains  []jsonGraphChain `json:"chains"`
	Graph   jsonGraphData    `json:"graph"`
	Nodes   int              `json:"nodes"`
	Edges   int              `json:"edges"`
	Stopped string           `json:"stopped,omitempty"`
}

// jsonGraphOf flattens a result graph into its JSON form.
func jsonGraphOf(res *engine.GraphResult) jsonGraphData {
	nodes := make([]jsonGraphNode, 0, len(res.Graph.Nodes))
	for _, n := range res.Graph.Nodes {
		nodes = append(nodes, jsonGraphNode{
			ID:      n.ID,
			Depth:   n.Depth,
			Decoder: n.Decoder,
			Hash:    n.OutputHash,
			Stop:    n.Stop,
		})
	}
	edges := make([]jsonGraphEdge, 0, len(res.Graph.Edges))
	for _, e := range res.Graph.Edges {
		edges = append(edges, jsonGraphEdge{
			From:       e.From,
			To:         e.To,
			Decoder:    e.Decoder,
			Confidence: e.Confidence,
		})
	}
	return jsonGraphData{Nodes: nodes, Edges: edges}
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

// maxDisplay caps how much decoded content the terminal shows. JSON
// output is never truncated; it is the way to get the full content.
const maxDisplay = 1024

// display shortens decoded output for the terminal: at most
// maxDisplay bytes, cut on a rune boundary, plus a marker with the
// full size. The full content stays available through --json.
func display(out []byte) string {
	if len(out) <= maxDisplay {
		return printable(out)
	}
	head := out[:maxDisplay]
	// The cut can land inside a multi-byte rune; drop the partial tail.
	for i := 0; len(head) > 0 && !utf8.ValidString(string(head)) && i < utf8.UTFMax; i++ {
		head = head[:len(head)-1]
	}
	return fmt.Sprintf("%s… [truncated, showing %d of %d bytes, full content via --json]",
		printable(head), len(head), len(out))
}
