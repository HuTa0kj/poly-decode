package runner

import (
	"fmt"
	"os"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"

	"github.com/HuTa0kj/poly-decode/engine"
)

// Flag options
type Options struct {
	Input   string
	Decoder string
	Limit   int
	// Budget options for the auto and graph modes. ParseOptions
	// pre-fills them with the engine defaults, so leaving the flags
	// out keeps the hardcoded behavior. MaxOutputSize is the
	// exception: it defaults to 0, which lets the engine derive the
	// limit from MaxInputSize.
	MaxInputSize   int
	MaxNodes       int
	MaxOutputSize  int
	MaxTotalOutput int
	Debug          bool
	JSON           bool
	Tree           bool
	Version        bool
}

func ParseOptions() (*Options, error) {
	options := &Options{}
	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription(ToolDesc)

	flagSet.CreateGroup("input", "Input",
		flagSet.StringVarP(&options.Input, "input", "i", "", "input text, a file path to read it from, or empty to read stdin"),
	)

	flagSet.CreateGroup("decoder", "Decoder",
		flagSet.StringVarP(&options.Decoder, "decoder", "t", "", "decoders to apply, comma separated, 'all', 'detect', 'auto' or 'graph'"),
	)

	// The budgets seed from the engine defaults, so the flag defaults
	// and the package defaults never drift apart.
	def := engine.DefaultConfig()
	flagSet.CreateGroup("limit", "Limit",
		flagSet.IntVarP(&options.Limit, "limit", "l", def.MaxDepth, "max decode depth for auto mode"),
		flagSet.IntVar(&options.MaxInputSize, "max-input-size", def.MaxInputSize, "input size budget in bytes for auto and graph modes"),
		flagSet.IntVar(&options.MaxNodes, "max-nodes", def.MaxNodes, "max decode nodes for auto and graph modes"),
		flagSet.IntVar(&options.MaxOutputSize, "max-output-size", 0, "per-layer decode output limit in bytes for auto and graph modes; 0 derives twice max-input-size, floored at 65536"),
		flagSet.IntVar(&options.MaxTotalOutput, "max-total-output", def.MaxTotalOutput, "cumulative decode output budget in bytes for auto and graph modes"),
	)

	flagSet.CreateGroup("debug", "Debug",
		flagSet.BoolVarP(&options.Debug, "debug", "d", false, ""),
	)

	flagSet.CreateGroup("output", "Output",
		flagSet.BoolVarP(&options.JSON, "json", "j", false, "write results as JSON to stdout, diagnostics stay on stderr"),
		flagSet.BoolVarP(&options.Tree, "tree", "tr", false, "graph mode: draw the decode graph as a tree instead of the chain listing"),
	)

	flagSet.CreateGroup("version", "Version",
		flagSet.BoolVar(&options.Version, "version", false, "display version and exit"),
	)

	if err := flagSet.Parse(); err != nil {
		return nil, fmt.Errorf("Parse flags error: %v", err)
	}

	// -version skips the banner and the input checks; the runner
	// prints it, so flag parsing stays free of side effects.
	if !options.Version {
		// Show banner and version
		ShowBanner()
	}

	// Warnings must be visible by default: decoder notes and input
	// warnings carry diagnostics the user acts on. Debug mode relaxes
	// the level further.
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	// Debug Mode
	if options.Debug {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelDebug)
	}
	// display timestamp
	gologger.DefaultLogger.SetTimestampWithFormat(true, levels.LevelFatal, "2006-01-02 15:04:05")

	// Validate options
	err := options.validateOptions()
	if err != nil {
		return nil, err
	}

	// Display options
	options.outputConfig()

	return options, nil
}

func (o *Options) validateOptions() error {
	// -version works without any payload or mode flag.
	if o.Version {
		return nil
	}
	// With no -i the payload is expected on stdin, but only require it
	// when stdin is a terminal: otherwise an interactive run would
	// appear to hang waiting for piped input that never comes.
	if o.Input == "" && stdinIsTerminal() {
		return fmt.Errorf("Input is required, use -i <text|file> or pipe input on stdin")
	}
	if o.Decoder == "" {
		return fmt.Errorf("Decoder is required, use -t <name>, -t all, -t detect, -t auto or -t graph")
	}
	if o.Limit <= 0 {
		return fmt.Errorf("Limit must be greater than 0")
	}
	// ParseOptions pre-fills the budgets, so a non-positive value here
	// is always an explicit flag value and rejected as one. The
	// exception is max-output-size: its flag default is 0, which asks
	// the engine to derive the limit, so only a negative value is wrong.
	if o.MaxInputSize <= 0 || o.MaxNodes <= 0 || o.MaxTotalOutput <= 0 || o.MaxOutputSize < 0 {
		return fmt.Errorf("Budgets must be greater than 0: max-input-size, max-nodes, max-total-output")
	}
	return nil
}

// engineConfig returns the engine configuration for the run: the
// engine defaults with the flag overrides applied. Budget fields left
// at zero (an Options built without ParseOptions) fall back to the
// engine defaults through engine normalization.
func (o *Options) engineConfig() engine.Config {
	cfg := engine.DefaultConfig()
	cfg.MaxDepth = o.Limit
	cfg.MaxInputSize = o.MaxInputSize
	cfg.MaxNodes = o.MaxNodes
	cfg.MaxOutputSize = o.MaxOutputSize
	cfg.MaxTotalOutput = o.MaxTotalOutput
	return cfg
}

// stdinIsTerminal reports whether stdin is attached to a terminal,
// used to tell an interactive run (no piped payload) apart from a pipe.
func stdinIsTerminal() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// Display Key Options
func (o *Options) outputConfig() {
	if o.Debug {
		gologger.Info().Msgf("Debug mode enabled")
		gologger.Debug().Msgf("Decoder: %s", o.Decoder)
	}
}
