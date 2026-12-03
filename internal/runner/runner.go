package runner

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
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
}

func New(options *Options) (*Runner, error) {
	input, err := loadInput(options.Input)
	if err != nil {
		return nil, err
	}
	return &Runner{Options: options, input: input}, nil
}

// loadInput returns the payload bytes. An empty value reads stdin so
// that payloads can be piped in. A value that names an existing regular
// file is read from disk so that long encoded text can be passed by
// path; anything else is treated as literal text.
func loadInput(value string) ([]byte, error) {
	if value == "" {
		return io.ReadAll(os.Stdin)
	}
	info, err := os.Stat(value)
	if err != nil {
		return []byte(value), nil
	}
	if info.IsDir() {
		return nil, fmt.Errorf("input %s is a directory", value)
	}
	return os.ReadFile(value)
}

// Run decodes the input and reports the elapsed time in seconds once
// the decode finished without errors.
func (r *Runner) Run() error {
	start := time.Now()
	err := r.run()
	if err != nil {
		return err
	}
	gologger.Info().Msgf("decode took %.3fs", time.Since(start).Seconds())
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
		r.printResult(d, result, multi)
	}
	return nil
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
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Confidence > candidates[j].Confidence
	})
	for _, d := range candidates {
		fmt.Printf("%-14s confidence=%.2f evidence=%v\n", d.Encoding, d.Confidence, d.Evidence)
		out := d.Output
		if !utf8.Valid(out) {
			out = []byte(strconv.Quote(string(out)))
		}
		fmt.Printf("  decoded: %s\n", out)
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
	for _, n := range res.Path() {
		if n.Decoder == "" {
			gologger.Info().Msgf("input: %d bytes", len(n.Input))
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
	out := res.Output()
	if !utf8.Valid(out) {
		out = []byte(strconv.Quote(string(out)))
	}
	fmt.Println(string(out))
	return nil
}

// runGraph explores the input with the multi-path engine and prints
// one report line per distinct terminal output: the decode chain and
// the decoded content.
func (r *Runner) runGraph() error {
	cfg := engine.DefaultConfig()
	cfg.MaxDepth = r.Options.Limit
	res, err := engine.NewGraph(cfg).Run(r.input)
	if err != nil {
		return err
	}
	groups := res.OutputGroups()
	for i, group := range groups {
		node := group[0]
		chain := res.Graph.PathTo(node)
		var names []string
		for _, e := range chain {
			names = append(names, e.Decoder)
		}
		joined := strings.Join(names, " → ")
		if joined == "" {
			joined = "(no decode)"
		}
		unit := "layers"
		if len(names) == 1 {
			unit = "layer"
		}
		out := node.Output
		if !utf8.Valid(out) {
			out = []byte(strconv.Quote(string(out)))
		}
		fmt.Printf("%d. [%d %s] %s\n   %s\n", i+1, len(names), unit, joined, out)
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
	out := result.Output
	if !utf8.Valid(out) {
		out = []byte(strconv.Quote(string(out)))
	}
	if labeled {
		fmt.Printf("%s: %s\n", d.Name(), out)
		return
	}
	fmt.Println(string(out))
}
