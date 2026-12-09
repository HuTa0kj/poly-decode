package main

import (
	"os"

	"github.com/projectdiscovery/gologger"

	"github.com/HuTa0kj/poly-decode/internal/runner"
)

func main() {
	options, err := runner.ParseOptions()
	if err != nil {
		gologger.Error().Msg(err.Error())
		os.Exit(1)
	}
	taskRunner, err := runner.New(options)
	if err != nil {
		gologger.Error().Msg(err.Error())
		os.Exit(1)
	}
	err = taskRunner.Run()
	if err != nil {
		gologger.Error().Msg(err.Error())
		os.Exit(1)
	}
	// -version prints one clean line; everything else closes with the
	// completion marker.
	if !options.Version {
		gologger.Info().Msg("Task Completed")
	}
}
