package engine

import (
	"fmt"
	"sort"

	"github.com/HuTa0kj/poly-decode/decoder"
	"github.com/HuTa0kj/poly-decode/detector"
)

// GraphNode is one content state of a Decode Graph exploration. The
// root node holds the original input; every other node holds the
// content produced by applying Decoder to its first parent's output.
// Nodes are unique by content: two decoders that produce the same
// content share one node, and each contributing decode is one edge
// into it.
type GraphNode struct {
	ID       int
	ParentID int
	Depth    int
	Decoder  string
	// InputHash identifies the bytes that were decoded to produce
	// Output. It equals OutputHash of the first parent.
	InputHash string
	// OutputHash identifies this node's content and doubles as the
	// node identity.
	OutputHash string
	Output     []byte
	// Input holds the bytes that were decoded to produce Output. It
	// is the first parent's output and equals Output for the root.
	Input []byte
	// Stop records why this node produced no outgoing edges:
	// "dead-end", "loop", "max-depth". It is empty for nodes that
	// have edges or have not been expanded.
	Stop  string
	Notes []string
}

// GraphEdge is one decode step from one node to another.
type GraphEdge struct {
	From    int
	To      int
	Decoder string
	// Confidence is the detection confidence recorded for this decode
	// step, so alternative paths can be compared.
	Confidence float64
}

// DecodeGraph is the result graph of a multi-path exploration. It is
// a directed acyclic graph over content nodes.
type DecodeGraph struct {
	Root  *GraphNode
	Nodes []*GraphNode // index i holds the node with ID i+1
	Edges []GraphEdge
	// out caches the edges grouped by source node. It is built on
	// first use, so callers must query it after the exploration is
	// complete and not while appending edges.
	out map[int][]GraphEdge
}

// Node returns the node with the given ID.
func (g *DecodeGraph) Node(id int) (*GraphNode, bool) {
	if id < 1 || id > len(g.Nodes) {
		return nil, false
	}
	return g.Nodes[id-1], true
}

// OutEdges returns the edges leaving the node with the given ID. The
// adjacency is built once, so repeated calls from path rendering stay
// cheap instead of scanning every edge.
func (g *DecodeGraph) OutEdges(id int) []GraphEdge {
	if g.out == nil {
		g.out = make(map[int][]GraphEdge, len(g.Nodes))
		for _, e := range g.Edges {
			g.out[e.From] = append(g.out[e.From], e)
		}
	}
	return g.out[id]
}

// PathTo returns one shortest chain of edges from the root to the
// node, or nil when the node is unreachable or is the root itself.
// Alternative paths stay visible in Edges and through AllPaths.
func (g *DecodeGraph) PathTo(n *GraphNode) []GraphEdge {
	if n == nil || g.Root == nil || n.ID == g.Root.ID {
		return nil
	}
	prev := map[int]GraphEdge{}
	visited := map[int]bool{g.Root.ID: true}
	queue := []int{g.Root.ID}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, e := range g.OutEdges(id) {
			if visited[e.To] {
				continue
			}
			visited[e.To] = true
			prev[e.To] = e
			if e.To == n.ID {
				var rev []GraphEdge
				for cur := n.ID; cur != g.Root.ID; {
					edge := prev[cur]
					rev = append(rev, edge)
					cur = edge.From
				}
				for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
					rev[i], rev[j] = rev[j], rev[i]
				}
				return rev
			}
			queue = append(queue, e.To)
		}
	}
	return nil
}

// AllPaths returns up to max decode chains from the root to the node,
// each chain listing its edges from the root to the target. Parallel
// edges between the same two nodes count as separate chains, because
// they name different decoders. Chains come out shortest first: the
// enumeration deepens iteratively, so a caller can cap the result and
// still keep the shortest chains. It returns nil when the node is
// unreachable or is the root itself.
func (g *DecodeGraph) AllPaths(n *GraphNode, max int) [][]GraphEdge {
	if n == nil || g.Root == nil || max <= 0 || n.ID == g.Root.ID {
		return nil
	}
	var out [][]GraphEdge
	visited := map[int]bool{g.Root.ID: true}
	var path []GraphEdge
	// walkDepth collects the paths whose length is exactly limit; a
	// shorter hit at the target was already collected in an earlier
	// round.
	var walkDepth func(id, limit int)
	walkDepth = func(id, limit int) {
		if len(out) >= max {
			return
		}
		if id == n.ID {
			if len(path) == limit {
				out = append(out, append([]GraphEdge(nil), path...))
			}
			return
		}
		if len(path) >= limit {
			return
		}
		for _, e := range g.OutEdges(id) {
			if visited[e.To] {
				continue
			}
			visited[e.To] = true
			path = append(path, e)
			walkDepth(e.To, limit)
			path = path[:len(path)-1]
			visited[e.To] = false
			if len(out) >= max {
				return
			}
		}
	}
	// A simple path cannot have more edges than the graph has nodes.
	for limit := 1; limit < len(g.Nodes) && len(out) < max; limit++ {
		walkDepth(g.Root.ID, limit)
	}
	return out
}

// GraphResult is the outcome of one graph exploration.
type GraphResult struct {
	Graph *DecodeGraph
	// Terminals lists the nodes without outgoing edges, in creation
	// order. They are the leaves of the exploration.
	Terminals []*GraphNode
	Nodes     int
	Trace     []TraceEntry
	// Stopped names the global budget that ended the exploration
	// early, if any.
	Stopped string
}

// OutputGroups groups the terminal nodes by content hash, so that
// paths ending in the same decoded content appear together.
func (r *GraphResult) OutputGroups() [][]*GraphNode {
	var groups [][]*GraphNode
	index := map[string]int{}
	for _, n := range r.Terminals {
		i, ok := index[n.OutputHash]
		if !ok {
			i = len(groups)
			index[n.OutputHash] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], n)
	}
	return groups
}

// GraphEngine explores every candidate decoder at every reachable
// content node and records the exploration as a graph. Budgets and
// dedup come from the same Config as the single-path engine.
type GraphEngine struct {
	Config    Config
	Decoders  *decoder.Registry
	Detectors *detector.Registry
}

// NewGraph returns a graph engine with the default registries.
func NewGraph(cfg Config) *GraphEngine {
	return &GraphEngine{Config: normalize(cfg), Decoders: decoder.Default(), Detectors: detector.Default()}
}

// NewGraphWithRegistries returns a graph engine on custom registries.
func NewGraphWithRegistries(cfg Config, decoders *decoder.Registry, detectors *detector.Registry) *GraphEngine {
	return &GraphEngine{Config: normalize(cfg), Decoders: decoders, Detectors: detectors}
}

// Run explores all candidate decoders at every node. Nodes are shared
// by content; an output that repeats the content of an ancestor is
// treated as a cycle and recorded without an edge, so the graph stays
// acyclic and the exploration terminates.
func (ge *GraphEngine) Run(input []byte) (*GraphResult, error) {
	if len(input) > ge.Config.MaxInputSize {
		return nil, fmt.Errorf("input size %d exceeds the limit of %d bytes", len(input), ge.Config.MaxInputSize)
	}
	hash := inputKey(input)
	root := &GraphNode{
		ID:         1,
		Depth:      0,
		InputHash:  hash,
		OutputHash: hash,
		Input:      input,
		Output:     input,
	}
	g := &DecodeGraph{Root: root, Nodes: []*GraphNode{root}}
	res := &GraphResult{Graph: g, Nodes: 1}
	st := &graphState{
		eng:       ge,
		res:       res,
		byContent: map[string]*GraphNode{root.OutputHash: root},
		executed:  map[string]bool{},
		queue:     []*GraphNode{root},
		out:       map[int][]GraphEdge{},
	}
	st.run()
	return res, nil
}

type graphState struct {
	eng         *GraphEngine
	res         *GraphResult
	byContent   map[string]*GraphNode
	executed    map[string]bool
	queue       []*GraphNode
	head        int
	totalOutput int
	// out mirrors the edges grouped by source node. The graph's own
	// adjacency is built lazily after the run; during the run edges
	// keep arriving, so cycle checks use this incremental view.
	out map[int][]GraphEdge
}

// run expands the queued nodes breadth-first. The budget checks run
// before a node is popped, so everything left in the queue after a
// stop is a coherent frontier.
func (st *graphState) run() {
	cfg := st.eng.Config
	for st.head < len(st.queue) {
		node := st.queue[st.head]
		if st.res.Nodes >= cfg.MaxNodes {
			st.res.Stopped = "max-nodes"
			st.trace(node, "limit", "", 0, fmt.Sprintf("max nodes %d reached", cfg.MaxNodes))
			break
		}
		if st.totalOutput >= cfg.MaxTotalOutput {
			st.res.Stopped = "output-budget"
			st.trace(node, "limit", "", 0, fmt.Sprintf("output budget %d bytes reached", cfg.MaxTotalOutput))
			break
		}
		st.head++
		st.expand(node)
	}
	// When a budget stopped the run, the queued-but-unexpanded nodes
	// are the frontier: they hold content that was found but never
	// expanded, so they carry the stop reason and count as leaves.
	// Without this a budget hit would hide everything explored so far.
	if st.res.Stopped != "" {
		for _, n := range st.queue[st.head:] {
			n.Stop = st.res.Stopped
		}
	}
	st.computeTerminals()
}

// expand tries every candidate decoder of one node.
func (st *graphState) expand(node *GraphNode) {
	cfg := st.eng.Config
	if node.Depth >= cfg.MaxDepth {
		node.Stop = "max-depth"
		st.trace(node, "limit", "", 0, fmt.Sprintf("max depth %d reached", cfg.MaxDepth))
		return
	}

	var candidates []detector.Detection
	for _, dt := range st.eng.Detectors.All() {
		if d := dt.Detect(node.Output); d.Matched {
			candidates = append(candidates, d)
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].Confidence > candidates[j].Confidence
	})
	if cfg.Trace {
		st.trace(node, "candidates", "", 0, describeCandidates(candidates))
	}

	edgesBefore := len(st.res.Graph.Edges)
	loopSeen := false
	for _, cand := range candidates {
		// The decoder registry is only consulted to keep the "no
		// paired decoder" diagnosis; the decode itself comes from the
		// detection below.
		if _, ok := st.eng.Decoders.Get(cand.Encoding); !ok {
			st.trace(node, "dead", cand.Encoding, cand.Confidence, "no paired decoder")
			continue
		}
		combo := comboKey(node.Output, cand.Encoding)
		if cfg.Dedup && st.executed[combo] {
			st.trace(node, "skip", cand.Encoding, cand.Confidence, "input and decoder already executed")
			continue
		}
		st.executed[combo] = true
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
		if existing, ok := st.byContent[key]; ok {
			if st.reaches(existing.ID, node.ID) {
				// The output repeats the content of an ancestor:
				// recording the edge would close a cycle.
				loopSeen = true
				st.trace(node, "loop", cand.Encoding, cand.Confidence,
					fmt.Sprintf("output repeats node %d; cycle prevented", existing.ID))
				st.note(node, "decode via %s repeats node %d content; cycle prevented", cand.Encoding, existing.ID)
				continue
			}
			st.addEdge(GraphEdge{From: node.ID, To: existing.ID, Decoder: cand.Encoding, Confidence: cand.Confidence})
			st.trace(node, "edge-shared", cand.Encoding, cand.Confidence, fmt.Sprintf("shared node %d", existing.ID))
			continue
		}
		if st.res.Nodes >= cfg.MaxNodes {
			st.trace(node, "limit", "", 0, fmt.Sprintf("max nodes %d reached", cfg.MaxNodes))
			st.res.Stopped = "max-nodes"
			continue
		}
		child := &GraphNode{
			ID:         st.res.Nodes + 1,
			ParentID:   node.ID,
			Depth:      node.Depth + 1,
			Decoder:    cand.Encoding,
			InputHash:  node.OutputHash,
			OutputHash: key,
			Input:      node.Output,
			Output:     out,
		}
		st.res.Graph.Nodes = append(st.res.Graph.Nodes, child)
		st.res.Nodes++
		st.byContent[key] = child
		st.addEdge(GraphEdge{From: node.ID, To: child.ID, Decoder: cand.Encoding, Confidence: cand.Confidence})
		st.trace(node, "edge", cand.Encoding, cand.Confidence, fmt.Sprintf("new node %d", child.ID))
		st.queue = append(st.queue, child)
	}

	if len(st.res.Graph.Edges) == edgesBefore {
		if loopSeen {
			node.Stop = "loop"
			st.trace(node, "dead-end", "", 0, "every decode repeated known content")
		} else {
			node.Stop = "dead-end"
			st.trace(node, "dead-end", "", 0, fmt.Sprintf("%d candidates produced no valid decode", len(candidates)))
		}
	}
}

// reaches reports whether the node with ID from can reach the node
// with ID to through the edges recorded so far.
func (st *graphState) reaches(from, to int) bool {
	if from == to {
		return true
	}
	visited := map[int]bool{from: true}
	queue := []int{from}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, e := range st.out[id] {
			if e.To == to {
				return true
			}
			if !visited[e.To] {
				visited[e.To] = true
				queue = append(queue, e.To)
			}
		}
	}
	return false
}

// addEdge records an edge in the graph and in the incremental
// adjacency used by the cycle checks.
func (st *graphState) addEdge(e GraphEdge) {
	st.res.Graph.Edges = append(st.res.Graph.Edges, e)
	st.out[e.From] = append(st.out[e.From], e)
}

// computeTerminals collects the nodes without outgoing edges.
func (st *graphState) computeTerminals() {
	from := make(map[int]bool, len(st.res.Graph.Edges))
	for _, e := range st.res.Graph.Edges {
		from[e.From] = true
	}
	var terminals []*GraphNode
	for _, n := range st.res.Graph.Nodes {
		if !from[n.ID] {
			terminals = append(terminals, n)
		}
	}
	st.res.Terminals = terminals
}

func (st *graphState) trace(node *GraphNode, kind, dec string, conf float64, detail string) {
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

func (st *graphState) note(node *GraphNode, format string, args ...any) {
	node.Notes = append(node.Notes, fmt.Sprintf(format, args...))
}
