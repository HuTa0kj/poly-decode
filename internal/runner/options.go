package runner

import (
	"fmt"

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
}

func ParseOptions() (*Options, error) {
	options := &Options{}
	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription(ToolDesc)

	flagSet.CreateGroup("input", "Input",
		flagSet.StringVarP(&options.Input, "input", "i", "", "input text, or a file path to read it from"),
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

	if err := flagSet.Parse(); err != nil {
		return nil, fmt.Errorf("Parse flags error: %v", err)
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
	//
	if o.Input == "" {
		return fmt.Errorf("Input is required")
	}
	if o.Decoder == "" {
		return fmt.Errorf("Decoder is required, use -t <name>, -t all, -t detect, -t auto or -t graph")
	}
	if o.Limit <= 0 {
		return fmt.Errorf("Limit must be greater than 0")
	}
	return nil
}

// Display Key Options
func (o *Options) outputConfig() {
	if o.Debug {
		gologger.Info().Msgf("Debug mode enabled")
		gologger.Debug().Msgf("Decoder: %s", o.Decoder)
	}
}
