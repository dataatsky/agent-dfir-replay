package main

import (
	"context"
	"flag"
	"io"
	"os"

	"github.com/agent-dfir/dfir-replay/internal/cli"
	"github.com/agent-dfir/dfir-replay/internal/tutorial"
)

func registerTutorialCommand(app *cli.App) {
	app.ExtraCommands["tutorial"] = func(ctx context.Context, args []string, stdout, stderr io.Writer) error {
		fs := flag.NewFlagSet("tutorial", flag.ContinueOnError)
		fs.SetOutput(stderr)
		module := fs.String("module", "all", "Tutorial module to run: all, 1, 2, 3, 4, or 5")
		auto := fs.Bool("auto", false, "Run non-interactively (auto-advance pauses and checkpoints)")
		workDir := fs.String("work-dir", "", "Optional directory for tutorial sandbox stores (temp dir if omitted)")

		normArgs := cli.ReorderFlagsFirst(args, map[string]bool{"auto": true})
		if err := fs.Parse(normArgs); err != nil {
			return err
		}

		return tutorial.Run(ctx, tutorial.Options{
			Module:  *module,
			Auto:    *auto,
			WorkDir: *workDir,
			In:      os.Stdin,
			Out:     stdout,
		})
	}
}
