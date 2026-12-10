package runner

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/projectdiscovery/gologger"

	"github.com/HuTa0kj/poly-decode/decoder"
	"github.com/HuTa0kj/poly-decode/detector"
	"github.com/HuTa0kj/poly-decode/engine"
)

type Runner struct {
	Options *Options
	// input is the resolved payload: stdin when Options.Input is empty,
	// the file content when it names an existing file, the raw value
	// otherwise.
	input []byte
	// Source records how the payload was read: "stdin", "file" or
	// "string". It is reported with the input size, so a mistyped
	// path shows up as an unexpected "string" source.
	Source string
}

func New(options *Options) (*Runner, error) {
	r := &Runner{Options: options}
	if options.Version {
		// -version prints and exits before any input is touched, so
		// it works without stdin or payload flags.
		return r, nil
	}
	input, source, err := loadInput(options.Input)
	if err != nil {
		return nil, err
	}
	r.input = input
	r.Source = source
	return r, nil
}

// loadInput returns the payload bytes and how they were read. An
// empty value reads stdin so that payloads can be piped in. A value
// that names an existing regular file is read from disk so that long
// encoded text can be passed by path; anything else is treated as
// literal text and reported as source "string".
func loadInput(value string) ([]byte, string, error) {
	if value == "" {
		b, err := io.ReadAll(os.Stdin)
		return b, "stdin", err
	}
	info, err := os.Stat(value)
	if err != nil {
		return []byte(value), "string", nil
	}
	if info.IsDir() {
		return nil, "", fmt.Errorf("input %s is a directory", value)
	}
	b, err := os.ReadFile(value)
	return b, "file", err
}

// Run decodes the input and reports the elapsed time in milliseconds
// once the decode finished without errors.
func (r *Runner) Run() error {
	if r.Options.Version {
		fmt.Printf("polydecode %s\n", Version)
		return nil
	}
	// Report how the payload was read, so that a mistyped file path
	// shows up as an unexpected "string" source instead of silently
	// decoding literal text.
	gologger.Info().Msgf("input source: %s (%d bytes)", r.Source, len(r.input))
	start := time.Now()
	err := r.run()
	if err != nil {
		return err
	}
	gologger.Info().Msgf("decode took %.3fms", time.Since(start).Seconds()*1000)
	return nil
}

// run dispatches to the mode selected with the -t option.
func (r *Runner) run() error {
	if r.Options.Decoder == "detect" {
		return r.runDetection()
	}
	if r.Options.Decoder == "auto" {
		return r.runAuto()
	}
	if r.Options.Decoder == "graph" {
		return r.runGraph()
	}
	decoders, err := r.resolveDecoders()
	if err != nil {
		return err
	}
	input := r.input
	multi := len(decoders) > 1
	results := make([]jsonDecodeResult, 0, len(decoders))
	for _, d := range decoders {
		result := d.Decode(input)
		if result.Error != nil {
			if !multi {
				return fmt.Errorf("%s: %w", d.Name(), result.Error)
			}
			gologger.Error().Msgf("%s: %v", d.Name(), result.Error)
			continue
		}
		// In multi-decoder mode only report decoders that changed
		// something, otherwise the output drowns in unchanged copies.
		if multi && !result.Changed {
			continue
		}
		if r.Options.JSON {
			results = append(results, newJSONDecodeResult(d, result))
			continue
		}
		r.printResult(d, result, multi)
	}
	if r.Options.JSON {
		return writeJSON(results)
	}
	return nil
}

// newJSONDecodeResult maps one decoder result to its JSON form.
func newJSONDecodeResult(d decoder.Decoder, result decoder.Result) jsonDecodeResult {
	out := jsonDecodeResult{
		Decoder: d.Name(),
		Output:  printable(result.Output),
		Changed: result.Changed,
	}
	if variant, ok := result.Metadata["variant"].(string); ok {
		out.Variant = variant
	}
	if binary, ok := result.Metadata["binary"].(bool); ok {
		out.Binary = binary
	}
	if notes, ok := result.Metadata["notes"].([]string); ok {
		out.Notes = notes
	}
	return out
}

// runDetection prints the candidate encodings reported by the
// detectors, most confident first.
func (r *Runner) runDetection() error {
	input := r.input
	var candidates []detector.Detection
	for _, dt := range detector.Default().All() {
		if d := dt.Detect(input); d.Matched {
			candidates = append(candidates, d)
		}
	}
	if len(candidates) == 0 {
		gologger.Info().Msg("no candidate encodings")
		if r.Options.JSON {
			return writeJSON([]jsonDetectResult{})
		}
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Confidence > candidates[j].Confidence
	})
	if r.Options.JSON {
		results := make([]jsonDetectResult, 0, len(candidates))
		for _, d := range candidates {
			results = append(results, jsonDetectResult{
				Encoding:   d.Encoding,
				Confidence: d.Confidence,
				Evidence:   d.Evidence,
				Output:     printable(d.Output),
			})
		}
		return writeJSON(results)
	}
	for _, d := range candidates {
		fmt.Printf("%-14s confidence=%.2f evidence=%v\n", d.Encoding, d.Confidence, d.Evidence)
		fmt.Printf("  decoded: %s\n", display(d.Output))
	}
	return nil
}

// runAuto restores the input with the recursive engine. The decode
// chain goes to stderr, the final decoded content to stdout.
func (r *Runner) runAuto() error {
	cfg := engine.DefaultConfig()
	cfg.MaxDepth = r.Options.Limit
	res, err := engine.New(cfg).Run(r.input)
	if err != nil {
		return err
	}
	if r.Options.JSON {
		path := make([]jsonAutoLayer, 0, len(res.Path()))
		for _, n := range res.Path() {
			layer := jsonAutoLayer{
				Depth:      n.Depth,
				InputBytes: len(n.Input),
				Decoder:    n.Decoder,
				Confidence: n.Confidence,
			}
			for _, c := range n.Candidates {
				layer.Candidates = append(layer.Candidates, jsonCandidateBrief{
					Encoding:   c.Encoding,
					Confidence: c.Confidence,
				})
			}
			path = append(path, layer)
		}
		return writeJSON(jsonAutoResult{Path: path, Output: printable(res.Output()), Stopped: res.Stopped})
	}
	for _, n := range res.Path() {
		if n.Decoder == "" {
			continue
		}
		gologger.Info().Msgf("layer %d: %s (confidence %.2f)", n.Depth, n.Decoder, n.Confidence)
	}
	if res.Stopped != "" {
		gologger.Info().Msgf("stopped: %s", res.Stopped)
	}
	if r.Options.Debug {
		for _, tr := range res.Trace {
			gologger.Debug().Msgf("[node %d depth %d] %s %s %.2f %s",
				tr.Node, tr.Depth, tr.Kind, tr.Decoder, tr.Confidence, tr.Detail)
		}
	}
	// The recovered content gets the same highlight as the graph
	// listing: bold green on an interactive terminal, plain when
	// piped, so redirected output stays clean.
	fmt.Println(paint("\x1b[1;32m", display(res.Output()), stdoutIsTTY()))
	return nil
}

// maxPaths caps how many decode chains graph mode reports per output
// group. Enumeration asks for one more so that truncation is detected
// exactly instead of assumed at the boundary.
const maxPaths = 8

// chainView is one decode chain: the decoder names and, in parallel,
// the confidence recorded for every step.
type chainView struct {
	names []string
	confs []float64
}

// graphChains collects every decode chain that reaches the group's
// terminal node, capped at maxPaths. AllPaths enumerates shortest
// first, so the cap keeps the shortest chains. Parallel edges between
// the same nodes are separate chains because they name different
// decoders. The second return value reports truncation.
func graphChains(g *engine.DecodeGraph, node *engine.GraphNode) ([]chainView, bool) {
	paths := g.AllPaths(node, maxPaths+1)
	truncated := len(paths) > maxPaths
	if truncated {
		paths = paths[:maxPaths]
	}
	chains := make([]chainView, 0, len(paths))
	for _, p := range paths {
		c := chainView{names: make([]string, 0, len(p)), confs: make([]float64, 0, len(p))}
		for _, e := range p {
			c.names = append(c.names, e.Decoder)
			c.confs = append(c.confs, e.Confidence)
		}
		chains = append(chains, c)
	}
	if len(chains) == 0 {
		chains = []chainView{{}}
	}
	return chains, truncated
}

// chainLine renders one chain for the listing: every decoder followed
// by its confidence, e.g. "url-query · 0.80 → url-path · 0.95".
func chainLine(c chainView) string {
	parts := make([]string, 0, len(c.names))
	for i, name := range c.names {
		parts = append(parts, fmt.Sprintf("%s · %.2f", name, c.confs[i]))
	}
	return strings.Join(parts, " → ")
}

// runGraph explores the input with the multi-path engine and prints
// one report per distinct terminal output: every decode chain that
// reaches it, shortest first. --tree draws the exploration as a tree
// instead, and --json stays machine-readable either way.
func (r *Runner) runGraph() error {
	cfg := engine.DefaultConfig()
	cfg.MaxDepth = r.Options.Limit
	res, err := engine.NewGraph(cfg).Run(r.input)
	if err != nil {
		return err
	}
	groups := res.OutputGroups()
	if r.Options.JSON {
		chains := make([]jsonGraphChain, 0, len(groups))
		for _, group := range groups {
			views, truncated := graphChains(res.Graph, group[0])
			paths := make([][]string, 0, len(views))
			for _, v := range views {
				paths = append(paths, v.names)
			}
			chains = append(chains, jsonGraphChain{
				Paths:          paths,
				PathsTruncated: truncated,
				Output:         printable(group[0].Output),
			})
		}
		return writeJSON(jsonGraphResult{
			Chains:  chains,
			Graph:   jsonGraphOf(res),
			Nodes:   res.Nodes,
			Edges:   len(res.Graph.Edges),
			Stopped: res.Stopped,
		})
	}
	if r.Options.Tree {
		renderTree(res)
	} else {
		printGraphGroups(res, groups)
	}
	gologger.Info().Msgf("graph: %d nodes, %d edges, %d distinct outputs", res.Nodes, len(res.Graph.Edges), len(groups))
	if res.Stopped != "" {
		gologger.Info().Msgf("stopped: %s", res.Stopped)
	}
	if r.Options.Debug {
		for _, tr := range res.Trace {
			gologger.Debug().Msgf("[node %d depth %d] %s %s %.2f %s",
				tr.Node, tr.Depth, tr.Kind, tr.Decoder, tr.Confidence, tr.Detail)
		}
	}
	return nil
}

// renderTree prints the graph as an ASCII tree from the root. Each
// edge is one line: the decoder and a short content preview. Every
// node is expanded once; an edge into an already drawn node prints a
// reference to it instead of repeating the subtree, so convergence
// points stay visible and the output stays linear in the graph size.
// Leaf nodes carry the reason the exploration stopped there. On an
// interactive terminal the decoder names are colored and the markers
// dimmed; piped output and NO_COLOR stay plain.
func renderTree(res *engine.GraphResult) {
	color := stdoutIsTTY()
	dec := func(s string) string { return paint("\x1b[36m", s, color) }
	dim := func(s string) string { return paint("\x1b[2m", s, color) }

	root := res.Graph.Root
	rootLine := flatten(root.Output, maxTreeContent) + dim("  (input)")
	if len(res.Graph.OutEdges(root.ID)) == 0 {
		rootLine = flatten(root.Output, maxTreeContent) + dim("  (input, no decode)")
	}
	fmt.Println(rootLine)
	expanded := map[int]bool{root.ID: true}
	var walk func(id int, prefix string)
	walk = func(id int, prefix string) {
		edges := res.Graph.OutEdges(id)
		for i, e := range edges {
			branch, childPrefix := "├── ", prefix+"│   "
			if i == len(edges)-1 {
				branch, childPrefix = "└── ", prefix+"    "
			}
			child, _ := res.Graph.Node(e.To)
			// Interior nodes only need identification; terminal leaves
			// hold the recovered content and may show more of it.
			limit := maxTreeContent
			if len(res.Graph.OutEdges(child.ID)) == 0 {
				limit = maxTreeLeaf
			}
			line := fmt.Sprintf("%s%s%s%s → %s", prefix, branch, dec(e.Decoder),
				dim(fmt.Sprintf(" · %.2f", e.Confidence)), flatten(child.Output, limit))
			if expanded[child.ID] {
				fmt.Printf("%s%s\n", line, dim(fmt.Sprintf("  (= %d)", child.ID)))
				continue
			}
			expanded[child.ID] = true
			// dead-end is how a finished terminal reads in the engine;
			// loop and max-depth are the cuts worth surfacing.
			suffix := ""
			if child.Stop != "" && child.Stop != "dead-end" {
				suffix = "  (" + child.Stop + ")"
			}
			fmt.Printf("%s%s\n", line, dim(suffix))
			walk(child.ID, childPrefix)
		}
	}
	walk(root.ID, "")
}

// stdoutIsTTY reports whether stdout is an interactive terminal. The
// graph views color their output only then; NO_COLOR disables it.
func stdoutIsTTY() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// paint wraps s in an ANSI style when on is true; empty strings stay
// empty so lines without annotations emit no escape sequences. The
// chain listing marks the recovered content bold green, the tree view
// uses cyan for decoder names and dim for markers.
func paint(style, s string, on bool) string {
	if on && s != "" {
		return style + s + "\x1b[0m"
	}
	return s
}

// Content caps for the tree view: interior node lines stay short so
// the structure reads at a glance, terminal leaves may show more
// since they hold the recovered content. The full content always
// stays available through --chains and --json.
const (
	maxTreeContent = 24
	maxTreeLeaf    = 200
)

// flatten makes decoded content safe for one tree line: newlines,
// carriage returns and tabs are escaped, and content past limit is
// cut on a rune boundary with a marker.
func flatten(out []byte, limit int) string {
	head := out
	more := ""
	if len(head) > limit {
		head = head[:limit]
		// The cut can land inside a multi-byte rune; drop the partial tail.
		for i := 0; len(head) > 0 && !utf8.ValidString(string(head)) && i < utf8.UTFMax; i++ {
			head = head[:len(head)-1]
		}
		more = fmt.Sprintf("… (+%d bytes)", len(out)-len(head))
	}
	s := printable(head)
	s = strings.ReplaceAll(s, "\n", "\\n")
	s = strings.ReplaceAll(s, "\r", "\\r")
	s = strings.ReplaceAll(s, "\t", "\\t")
	return s + more
}

// printGraphGroups writes the flat chain listing, the default graph
// view: one numbered entry per distinct terminal output, shortest
// chain first, the rest as alt lines. Every decoder carries the
// confidence of its step, and the recovered content is highlighted on
// an interactive terminal. --tree selects the tree.
func printGraphGroups(res *engine.GraphResult, groups [][]*engine.GraphNode) {
	color := stdoutIsTTY()
	for i, group := range groups {
		chains, truncated := graphChains(res.Graph, group[0])
		shortest := chains[0]
		joined := chainLine(shortest)
		if joined == "" {
			joined = "(no decode)"
		}
		unit := "layers"
		if len(shortest.names) == 1 {
			unit = "layer"
		}
		label := fmt.Sprintf("[%d %s]", len(shortest.names), unit)
		if len(chains) > 1 {
			label = fmt.Sprintf("[%d %s, %d paths]", len(shortest.names), unit, len(chains))
		}
		fmt.Printf("%d. %s %s\n", i+1, label, joined)
		for _, alt := range chains[1:] {
			fmt.Printf("   alt: %s\n", chainLine(alt))
		}
		if truncated {
			fmt.Printf("   (paths capped at %d)\n", maxPaths)
		}
		fmt.Printf("   %s\n", paint("\x1b[1;32m", display(group[0].Output), color))
	}
}

// resolveDecoders returns the decoders selected with the -t option.
func (r *Runner) resolveDecoders() ([]decoder.Decoder, error) {
	reg := decoder.Default()
	if r.Options.Decoder == "all" {
		return reg.All(), nil
	}
	var selected []decoder.Decoder
	for _, name := range strings.Split(r.Options.Decoder, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		d, ok := reg.Get(name)
		if !ok {
			return nil, fmt.Errorf("unknown decoder %q, available: %s", name, availableNames(reg))
		}
		selected = append(selected, d)
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("no decoder specified")
	}
	return selected, nil
}

func availableNames(reg *decoder.Registry) string {
	var names []string
	for _, d := range reg.All() {
		names = append(names, d.Name())
	}
	return strings.Join(names, ", ")
}

// printResult writes the decoded output to stdout. Output that is not
// valid UTF-8 is escaped so terminals stay readable. Diagnostics such
// as notes and metadata go to stderr through gologger.
func (r *Runner) printResult(d decoder.Decoder, result decoder.Result, labeled bool) {
	if notes, ok := result.Metadata["notes"].([]string); ok {
		for _, n := range notes {
			gologger.Warning().Msgf("%s: %s", d.Name(), n)
		}
	}
	if r.Options.Debug {
		gologger.Debug().Msgf("%s: changed=%v variant=%v binary=%v",
			d.Name(), result.Changed, result.Metadata["variant"], result.Metadata["binary"])
	}
	out := display(result.Output)
	if labeled {
		fmt.Printf("%s: %s\n", d.Name(), out)
		return
	}
	fmt.Println(out)
}
