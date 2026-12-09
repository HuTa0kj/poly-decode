// Tests for the multi-path Decode Graph exploration.
package engine_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/decoder"
	"github.com/HuTa0kj/poly-decode/detector"
	"github.com/HuTa0kj/poly-decode/engine"
)

func TestGraphSharesNodeAcrossDecoders(t *testing.T) {
	// url-query and url-path both decode "%2527" to "%27": one shared
	// node with two incoming edges.
	res := runGraph(t, "%2527")
	if res.Nodes != 3 {
		t.Fatalf("nodes = %d, want 3", res.Nodes)
	}
	if len(res.Graph.Edges) != 4 {
		t.Errorf("edges = %d, want 4", len(res.Graph.Edges))
	}
	if len(res.Terminals) != 1 || res.Terminals[0].ID != 3 {
		t.Fatalf("terminals = %v, want node 3 only", terminalIDs(res))
	}
	if string(res.Terminals[0].Output) != "'" {
		t.Errorf("terminal output = %q, want %q", res.Terminals[0].Output, "'")
	}
	// The shared content nodes carry two edges each.
	rootOut := res.Graph.OutEdges(1)
	if len(rootOut) != 2 || rootOut[0].Decoder != "url-query" || rootOut[1].Decoder != "url-path" {
		t.Errorf("root out-edges = %v, want url-query and url-path", rootOut)
	}
}

func TestGraphSameResultPaths(t *testing.T) {
	// Four chains (query/path combinations) lead to the same content.
	res := runGraph(t, "%2527")
	target := res.Terminals[0]
	paths := res.Graph.AllPaths(target, 10)
	if len(paths) != 4 {
		t.Fatalf("paths = %d, want 4", len(paths))
	}
	combos := map[string]bool{}
	for _, p := range paths {
		if len(p) != 2 || p[0].From != 1 || p[1].To != 3 {
			t.Errorf("path = %v, want edges 1 -> 2 -> 3", p)
		}
		combos[p[0].Decoder+"/"+p[1].Decoder] = true
	}
	if len(combos) != 4 {
		t.Errorf("decoder combinations = %v, want all four query/path pairs", combos)
	}
	// PathTo returns one shortest chain with two decode steps.
	chain := res.Graph.PathTo(target)
	if len(chain) != 2 || chain[0].Decoder != "url-query" || chain[1].Decoder != "url-query" {
		t.Errorf("path chain = %v, want url-query twice", chain)
	}
	// The cap is honored.
	if got := res.Graph.AllPaths(target, 2); len(got) != 2 {
		t.Errorf("capped paths = %d, want 2", len(got))
	}
}

func TestGraphDistinctOutputs(t *testing.T) {
	// "+" distinguishes the two URL variants, so the graph ends with
	// two different terminal contents.
	res := runGraph(t, "a+b%20c")
	groups := res.OutputGroups()
	if len(groups) != 2 {
		t.Fatalf("output groups = %d, want 2", len(groups))
	}
	seen := map[string]bool{}
	for _, g := range groups {
		seen[string(g[0].Output)] = true
	}
	if !seen["a b c"] || !seen["a+b c"] {
		t.Errorf("outputs = %v, want both URL variants", seen)
	}
}

func TestGraphNoProgress(t *testing.T) {
	res := runGraph(t, "hello")
	if res.Nodes != 1 || len(res.Graph.Edges) != 0 {
		t.Errorf("nodes = %d, edges = %d, want a single untouched root", res.Nodes, len(res.Graph.Edges))
	}
	if len(res.Terminals) != 1 || res.Terminals[0] != res.Graph.Root {
		t.Errorf("terminals = %v, want the root", terminalIDs(res))
	}
	if res.Stopped != "" {
		t.Errorf("stopped = %q, want empty", res.Stopped)
	}
}

// TestGraphAllPathsShortestFirst verifies the shortest-first guarantee:
// a longer chain found earlier in the edge order must not displace a
// shorter one. The const decoder reaches the target in one step; the
// append decoder builds detours, so depth-first order would list the
// two-step chain first.
func TestGraphAllPathsShortestFirst(t *testing.T) {
	decReg := decoder.NewRegistry()
	detReg := detector.NewRegistry()
	decReg.MustRegister(&stubDecoder{name: "append", fn: appendFn})
	detReg.MustRegister(&stubDetector{name: "append", fn: appendFn})
	decReg.MustRegister(&stubDecoder{name: "const", fn: constFn})
	detReg.MustRegister(&stubDetector{name: "const", fn: constFn})
	res, err := engine.NewGraphWithRegistries(engine.DefaultConfig(), decReg, detReg).Run([]byte("ab"))
	if err != nil {
		t.Fatal(err)
	}
	target, ok := func() (*engine.GraphNode, bool) {
		for _, n := range res.Graph.Nodes {
			if string(n.Output) == "z" {
				return n, true
			}
		}
		return nil, false
	}()
	if !ok {
		t.Fatal("no node decoding to z")
	}
	paths := res.Graph.AllPaths(target, 10)
	if len(paths) < 3 {
		t.Fatalf("paths = %d, want at least three chains", len(paths))
	}
	// Every chain is longer than the one before it.
	for i := 1; i < len(paths); i++ {
		if len(paths[i]) < len(paths[i-1]) {
			t.Errorf("paths not shortest first: chain %d has %d edges, chain %d has %d",
				i-1, len(paths[i-1]), i, len(paths[i]))
		}
	}
	// The shortest chain is the direct const decode.
	if string(paths[0][0].Decoder) != "const" || len(paths[0]) != 1 {
		t.Errorf("shortest chain = %v, want one const step", paths[0])
	}
	// Edges carry the detection confidence for the step.
	if paths[0][0].Confidence != 0.9 {
		t.Errorf("edge confidence = %.2f, want 0.9 from the stub detector", paths[0][0].Confidence)
	}
	if res.Graph.AllPaths(res.Graph.Root, 5) != nil {
		t.Error("AllPaths to the root should be nil")
	}
}

// constFn maps any input to "z", so every node reaches the same
// content in one step.
func constFn(b []byte) []byte {
	if string(b) == "z" {
		return []byte("z!")
	}
	return []byte("z")
}

func runGraph(t *testing.T, input string) *engine.GraphResult {
	t.Helper()
	res, err := engine.NewGraph(engine.DefaultConfig()).Run([]byte(input))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res
}

// TestGraphBranchBudget verifies the node budget caps a branching
// exploration.
func TestGraphBranchBudget(t *testing.T) {
	decReg, detReg := stubTwoBranchRegistries()
	cfg := engine.DefaultConfig()
	cfg.MaxNodes = 7
	res, err := engine.NewGraphWithRegistries(cfg, decReg, detReg).Run([]byte("ab"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Stopped != "max-nodes" {
		t.Errorf("stopped = %q, want max-nodes", res.Stopped)
	}
	if res.Nodes != 7 {
		t.Errorf("nodes = %d, want 7", res.Nodes)
	}
	if got := res.Graph.OutEdges(1); len(got) != 2 {
		t.Errorf("root out-edges = %d, want 2 branches", len(got))
	}
	// The queued nodes the budget cut are the frontier of the
	// exploration: they stay visible as terminals with the stop
	// reason instead of silently disappearing.
	if len(res.Terminals) == 0 {
		t.Fatalf("terminals = %v, want the queued frontier", terminalIDs(res))
	}
	for _, n := range res.Terminals {
		if n.Stop != "max-nodes" {
			t.Errorf("terminal %d stop = %q, want max-nodes", n.ID, n.Stop)
		}
	}
}

// TestGraphLoopPrevention verifies that an output repeating an
// ancestor's content does not close a cycle in the graph.
func TestGraphLoopPrevention(t *testing.T) {
	decReg, detReg := stubSwapRegistries()
	res, err := engine.NewGraphWithRegistries(engine.DefaultConfig(), decReg, detReg).Run([]byte("abcd"))
	if err != nil {
		t.Fatal(err)
	}
	// abcd -> bacd, then the swap repeats the root content.
	if res.Nodes != 2 {
		t.Errorf("nodes = %d, want 2", res.Nodes)
	}
	if res.Stopped != "" {
		t.Errorf("stopped = %q, want empty", res.Stopped)
	}
	if len(res.Terminals) != 1 || res.Terminals[0].Stop != "loop" {
		t.Errorf("terminals = %v, want node 2 stopped by loop", terminalIDs(res))
	}
	if len(res.Graph.Edges) != 1 {
		t.Errorf("edges = %d, want 1 without a back edge", len(res.Graph.Edges))
	}
}

func TestGraphMaxDepth(t *testing.T) {
	decReg, detReg := stubAppendRegistries()
	cfg := engine.DefaultConfig()
	cfg.MaxDepth = 3
	res, err := engine.NewGraphWithRegistries(cfg, decReg, detReg).Run([]byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Nodes != 4 {
		t.Errorf("nodes = %d, want 4", res.Nodes)
	}
	if len(res.Terminals) != 1 || res.Terminals[0].Depth != 3 || res.Terminals[0].Stop != "max-depth" {
		t.Errorf("terminals = %v, want the depth-3 node stopped by max-depth", terminalIDs(res))
	}
}

func TestGraphOversizedInput(t *testing.T) {
	cfg := engine.DefaultConfig()
	cfg.MaxInputSize = 8
	eng := engine.NewGraph(cfg)
	if _, err := eng.Run([]byte("123456789")); err == nil {
		t.Error("expected error for oversized input")
	}
}

func terminalIDs(res *engine.GraphResult) []int {
	var ids []int
	for _, n := range res.Terminals {
		ids = append(ids, n.ID)
	}
	return ids
}

// stubRegistries builds one decoder and one detector per name, all
// applying the same fn.
func stubRegistries(fn func([]byte) []byte, names ...string) (*decoder.Registry, *detector.Registry) {
	decReg := decoder.NewRegistry()
	detReg := detector.NewRegistry()
	for _, name := range names {
		decReg.MustRegister(&stubDecoder{name: name, fn: fn})
		detReg.MustRegister(&stubDetector{name: name, fn: fn})
	}
	return decReg, detReg
}

// stubTwoBranchRegistries provides two decoders with different
// outputs so that every node branches in two.
func stubTwoBranchRegistries() (*decoder.Registry, *detector.Registry) {
	decReg := decoder.NewRegistry()
	detReg := detector.NewRegistry()
	decReg.MustRegister(&stubDecoder{name: "dup", fn: doubleFn})
	detReg.MustRegister(&stubDetector{name: "dup", fn: doubleFn})
	decReg.MustRegister(&stubDecoder{name: "ext", fn: appendFn})
	detReg.MustRegister(&stubDetector{name: "ext", fn: appendFn})
	return decReg, detReg
}

func stubSwapRegistries() (*decoder.Registry, *detector.Registry) {
	return stubRegistries(swapFn, "swap")
}

func stubAppendRegistries() (*decoder.Registry, *detector.Registry) {
	return stubRegistries(appendFn, "stub")
}
