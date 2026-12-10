// Command genroks-agent is the Genroks endpoint agent.
//
// It is read-only: it observes a small set of security settings and reports
// them. It listens on no ports and never runs commands sent from the cloud.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Genroks/genroks-agents/internal/collector"
	"github.com/Genroks/genroks-agents/internal/device"
	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/scan"
	"github.com/Genroks/genroks-agents/internal/version"
)

const usage = `genroks-agent: read-only endpoint compliance agent

Usage:
  genroks-agent version
  genroks-agent scan [--trigger=manual] [--context=system]

Commands:
  version   Print the agent version.
  scan      Run all checks once and print the report as JSON. Nothing is sent.

Planned, not implemented yet: enroll, heartbeat, run.
`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Printf("genroks-agent %s %s\n", version.Version, version.Commit)
		return 0
	case "scan":
		return runScan(args[1:])
	case "enroll", "heartbeat", "run":
		fmt.Fprintf(os.Stderr, "genroks-agent: %q is not implemented yet\n", args[0])
		return 2
	case "-h", "--help", "help":
		fmt.Print(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "genroks-agent: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	trigger := fs.String("trigger", protocol.TriggerManual, "initial, scheduled, manual or retry")
	ctxName := fs.String("context", protocol.ContextSystem, "system or user")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	report := scan.Run(ctx, scan.Options{
		DeviceID:     "unenrolled",
		AgentVersion: version.Version,
		AgentCommit:  version.Commit,
		Trigger:      *trigger,
		Context:      *ctxName,
		Device:       device.Collect(),
		Collectors:   collector.Platform(),
		Env:          collector.DefaultEnv(),
	})

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, "genroks-agent: cannot write report:", err)
		return 1
	}
	return 0
}
