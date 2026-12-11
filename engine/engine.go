// Package engine connects the detector and decoder layers and
// restores encoded input automatically, layer by layer.
//
// The first version follows a single-path strategy: at every layer
// the candidates are sorted by confidence and the first one that
// produces a valid decode (no error and a changed output) is chosen;
// its output becomes the input of the next layer. Combination paths
// are not explored.
package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/HuTa0kj/poly-decode/decoder"
	"github.com/HuTa0kj/poly-decode/detector"
)

// Config bounds an engine run. The defaults are initial research
// values, meant to be tuned against real samples later.
//
// Every field is optional: a zero or negative limit falls back to the
// value in DefaultConfig, so a partial Config such as
// Config{MaxDepth: 5} keeps the other budgets at their defaults and
// Config{} runs entirely on the defaults.
type Config struct {
	// MaxDepth limits how many decode layers may be chained.
	MaxDepth int
	// MaxNodes limits the total number of nodes, including the root.
	MaxNodes int
	// MaxInputSize rejects inputs larger than this many bytes.
	MaxInputSize int
	// MaxOutputSize rejects any single decode output larger than this
	// many bytes: the candidate is skipped and the path continues with
	// the next one. Zero derives twice MaxInputSize, since no built-in
	// decoder legitimately grows its input, floored at
	// minMaxOutputSize so tiny payloads keep decoding.
	MaxOutputSize int
	// MaxTotalOutput is the budget for the cumulative size of all
	// decode outputs; exploration stops when it is reached.
	MaxTotalOutput int
	// Dedup skips decode attempts for input and decoder combinations
	// that already ran.
	Dedup bool
	// Trace records one entry per decision for inspection.
	Trace bool
}

// DefaultConfig returns the initial engine configuration.
func DefaultConfig() Config {
	return Config{
		MaxDepth:       12,
		MaxNodes:       256,
		MaxInputSize:   1 << 20, // 1 MB
		MaxTotalOutput: 4 << 20, // 4 MB
		Dedup:          true,
		Trace:          true,
	}
}

// normalize replaces non-positive limits with the defaults. The
// per-layer output limit is derived after MaxInputSize is resolved, so
// raising the input budget raises the output limit with it.
func normalize(cfg Config) Config {
	def := DefaultConfig()
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = def.MaxDepth
	}
	if cfg.MaxNodes <= 0 {
		cfg.MaxNodes = def.MaxNodes
	}
	if cfg.MaxInputSize <= 0 {
		cfg.MaxInputSize = def.MaxInputSize
	}
	if cfg.MaxOutputSize <= 0 {
		cfg.MaxOutputSize = 2 * cfg.MaxInputSize
		if cfg.MaxOutputSize < minMaxOutputSize {
			cfg.MaxOutputSize = minMaxOutputSize
		}
	}
	if cfg.MaxTotalOutput <= 0 {
		cfg.MaxTotalOutput = def.MaxTotalOutput
	}
	return cfg
}

// minMaxOutputSize floors the derived per-layer output limit, so
// payloads far smaller than MaxInputSize are never rejected for
// growing beyond twice their own size.
const minMaxOutputSize = 64 << 10

// Node is one layer of the decode chain. The root node holds the
// original input; every other node holds the output of applying one
// decoder to its parent's output.
type Node struct {
	ID         int
	Input      []byte
	Output     []byte
	Decoder    string
	Confidence float64
	Depth      int
	Parent     *Node
	Children   []*Node
	// Chosen names the decoder used to continue from this node.
	Chosen string
	// Candidates lists the matched detections considered at this
	// node, most confident first, so that not-taken options stay
	// visible.
	Candidates []detector.Detection
	// Stop records why exploration ended at this node: "dead-end",
	// "loop", "max-depth", "max-nodes" or "output-budget". It is
	// empty while the path continues from here.
	Stop  string
	Notes []string
}

// TraceEntry is one recorded engine decision.
type TraceEntry struct {
	Depth      int
	Node       int
	Kind       string
	Decoder    string
	Confidence float64
	Detail     string
}

// Result is the outcome of one engine run.
type Result struct {
	Root  *Node
	Final *Node
	Nodes int
	Trace []TraceEntry
	// Stopped names why the deepest node could not continue further.
	Stopped string
}

// Path returns the chain of nodes from the root to the final node.
func (r *Result) Path() []*Node {
	if r.Final == nil {
		return nil
	}
	var rev []*Node
	for n := r.Final; n != nil; n = n.Parent {
		rev = append(rev, n)
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// Decoders returns the decoder names along the path, in order.
func (r *Result) Decoders() []string {
	var names []string
	for _, n := range r.Path() {
		if n.Decoder != "" {
			names = append(names, n.Decoder)
		}
	}
	return names
}

// Output returns the decoded content of the final node. It equals
// the original input when nothing could be decoded.
func (r *Result) Output() []byte {
	if r.Final == nil {
		return nil
	}
	return r.Final.Output
}

// Engine runs automatic recursive decoding.
type Engine struct {
	Config    Config
	Decoders  *decoder.Registry
	Detectors *detector.Registry
}

// New returns an engine with the default decoder and detector
// registries.
func New(cfg Config) *Engine {
	return &Engine{Config: normalize(cfg), Decoders: decoder.Default(), Detectors: detector.Default()}
}

// NewWithRegistries returns an engine built on custom registries.
func NewWithRegistries(cfg Config, decoders *decoder.Registry, detectors *detector.Registry) *Engine {
	return &Engine{Config: normalize(cfg), Decoders: decoders, Detectors: detectors}
}

// Run decodes input automatically and returns the decode chain.
// Failed decodes never replace the content: the final node always
// holds either a valid decode result or the untouched input.
func (e *Engine) Run(input []byte) (*Result, error) {
	if len(input) > e.Config.MaxInputSize {
		return nil, fmt.Errorf("input size %d exceeds the limit of %d bytes", len(input), e.Config.MaxInputSize)
	}
	root := &Node{ID: 1, Input: input, Output: input, Depth: 0}
	res := &Result{Root: root, Final: root, Nodes: 1}
	st := &runState{
		eng:      e,
		res:      res,
		byInput:  map[string]*Node{inputKey(input): root},
		executed: map[string]bool{},
	}
	st.expand(root)
	for n := root; len(n.Children) > 0; n = n.Children[0] {
		res.Final = n.Children[0]
	}
	res.Stopped = res.Final.Stop
	return res, nil
}

type runState struct {
	eng         *Engine
	res         *Result
	byInput     map[string]*Node
	executed    map[string]bool
	totalOutput int
}

// expand tries to move one node further down the single path.
func (st *runState) expand(node *Node) {
	cfg := st.eng.Config
	switch {
	case node.Depth >= cfg.MaxDepth:
		node.Stop = "max-depth"
		st.trace(node, "limit", "", 0, fmt.Sprintf("max depth %d reached", cfg.MaxDepth))
		return
	case st.res.Nodes >= cfg.MaxNodes:
		node.Stop = "max-nodes"
		st.trace(node, "limit", "", 0, fmt.Sprintf("max nodes %d reached", cfg.MaxNodes))
		return
	case st.totalOutput >= cfg.MaxTotalOutput:
		node.Stop = "output-budget"
		st.trace(node, "limit", "", 0, fmt.Sprintf("output budget %d bytes reached", cfg.MaxTotalOutput))
		return
	}

	// Collect the candidates, most confident first.
	var candidates []detector.Detection
	for _, dt := range st.eng.Detectors.All() {
		if d := dt.Detect(node.Input); d.Matched {
			candidates = append(candidates, d)
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].Confidence > candidates[j].Confidence
	})
	node.Candidates = candidates
	if cfg.Trace {
		st.trace(node, "candidates", "", 0, describeCandidates(candidates))
	}

	for _, cand := range candidates {
		// The decoder registry is only consulted to keep the "no
		// paired decoder" diagnosis; the decode itself comes from the
		// detection below.
		if _, ok := st.eng.Decoders.Get(cand.Encoding); !ok {
			st.trace(node, "dead", cand.Encoding, cand.Confidence, "no paired decoder")
			continue
		}
		if cfg.Dedup && st.executed[comboKey(node.Input, cand.Encoding)] {
			st.trace(node, "skip", cand.Encoding, cand.Confidence, "input and decoder already executed")
			continue
		}
		st.executed[comboKey(node.Input, cand.Encoding)] = true
		// The detector already ran the paired decoder to produce this
		// candidate, and a matched detection implies a decode that
		// succeeded and changed the input, so the recorded output is
		// reused instead of decoded again.
		out := cand.Output
		if len(out) > cfg.MaxOutputSize {
			st.trace(node, "dead", cand.Encoding, cand.Confidence,
				fmt.Sprintf("output of %d bytes exceeds the per-layer limit of %d", len(out), cfg.MaxOutputSize))
			st.note(node, "%s output of %d bytes exceeds the per-layer limit of %d; candidate skipped",
				cand.Encoding, len(out), cfg.MaxOutputSize)
			continue
		}
		st.totalOutput += len(out)
		key := inputKey(out)
		if existing, ok := st.byInput[key]; ok {
			// The output repeats an input that was already seen: a
			// loop. The existing node stays shared and this path ends
			// instead of running the cycle forever.
			node.Stop = "loop"
			st.trace(node, "loop", cand.Encoding, cand.Confidence, fmt.Sprintf("output repeats node %d", existing.ID))
			st.note(node, "output repeats node %d input via %s; path stopped", existing.ID, cand.Encoding)
			return
		}
		child := &Node{
			ID:         st.res.Nodes + 1,
			Input:      out,
			Output:     out,
			Decoder:    cand.Encoding,
			Confidence: cand.Confidence,
			Depth:      node.Depth + 1,
			Parent:     node,
		}
		st.res.Nodes++
		st.byInput[key] = child
		node.Children = append(node.Children, child)
		node.Chosen = cand.Encoding
		st.trace(node, "chosen", cand.Encoding, cand.Confidence, "")
		st.expand(child)
		return // single path: the first working candidate wins
	}

	if node.Chosen == "" {
		node.Stop = "dead-end"
		st.trace(node, "dead-end", "", 0, fmt.Sprintf("%d candidates produced no valid decode", len(candidates)))
		st.note(node, "%d candidates produced no valid decode", len(candidates))
	}
}

func (st *runState) trace(node *Node, kind, dec string, conf float64, detail string) {
	if !st.eng.Config.Trace {
		return
	}
	st.res.Trace = append(st.res.Trace, TraceEntry{
		Depth:      node.Depth,
		Node:       node.ID,
		Kind:       kind,
		Decoder:    dec,
		Confidence: conf,
		Detail:     detail,
	})
}

func (st *runState) note(node *Node, format string, args ...any) {
	node.Notes = append(node.Notes, fmt.Sprintf(format, args...))
}

func describeCandidates(cands []detector.Detection) string {
	if len(cands) == 0 {
		return "no candidates"
	}
	s := fmt.Sprintf("%d candidates:", len(cands))
	for i, c := range cands {
		if i > 0 {
			s += ","
		}
		s += fmt.Sprintf(" %s@%.2f", c.Encoding, c.Confidence)
	}
	return s
}

// inputKey hashes input bytes into a compact identity key.
func inputKey(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// comboKey identifies one input and decoder combination.
func comboKey(input []byte, decoderName string) string {
	return inputKey(input) + "|" + decoderName
}
