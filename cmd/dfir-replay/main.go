package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/agent-dfir/dfir-replay/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app := cli.NewApp()
	registerScenarioCommand(app)
	registerTutorialCommand(app)
	os.Exit(app.Run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
