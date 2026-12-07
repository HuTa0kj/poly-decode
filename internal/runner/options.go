package runner

import (
	"fmt"
	"os"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
)

// Flag options
type Options struct {
	Input   string
	Decoder string
	Limit   int
	Debug   bool
	JSON    bool
	Tree    bool
	Version bool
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

	flagSet.CreateGroup("limit", "Limit",
		flagSet.IntVarP(&options.Limit, "limit", "l", 12, "max decode depth for auto mode"),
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

	// -version stands alone: print it and skip the banner, input checks
	// and other config output.
	if options.Version {
		fmt.Printf("polydecode %s\n", Version)
		os.Exit(0)
	}

	// Show banner and version
	ShowBanner()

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
	return nil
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
