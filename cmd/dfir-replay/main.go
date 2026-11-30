package main

import (
	"context"
	"os"

	"github.com/agent-dfir/dfir-replay/internal/cli"
)

func main() {
	app := cli.NewApp()
	registerScenarioCommand(app)
	registerTutorialCommand(app)
	os.Exit(app.Run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}
