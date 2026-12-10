// Command genroks-agent is the Genroks endpoint agent.
//
// It is read-only: it observes a small set of security settings and reports
// them to Genroks. It listens on no network port and never runs commands
// sent from the cloud.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Genroks/genroks-agents/internal/agent"
	"github.com/Genroks/genroks-agents/internal/install"
	"github.com/Genroks/genroks-agents/internal/logging"
	"github.com/Genroks/genroks-agents/internal/privilege"
	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/state"
	"github.com/Genroks/genroks-agents/internal/version"
)

const usage = `genroks-agent: read-only security checks for Genroks

Usage:
  genroks-agent <command> [options]

Commands:
  scan        Run every check now and print the report. Nothing is sent.
  install     Install the agent and connect this computer to Genroks.
              Options: --server URL --token TOKEN [--reenroll]
  status      Show the connection, the last scan and waiting reports.
  run         Do what is due: send, scan, heartbeat. The OS runs this hourly.
              Options: [--scan-now]
  uninstall   Remove the agent, its schedule and its local data.
  version     Print the version.

install, run and uninstall need administrator rights (sudo on Linux and
macOS, an elevated PowerShell on Windows). scan works without them but
reports fewer facts.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	info := protocol.Agent{Version: version.Version, Commit: version.Commit}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "genroks-agent %s %s %s/%s\n", version.Version, version.Commit, runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	case "scan":
		return cmdScan(ctx, rest, info, stdout, stderr)
	case "install":
		return cmdInstall(ctx, rest, info, stdout, stderr)
	case "run":
		return cmdRun(ctx, rest, info, stderr)
	case "status":
		return cmdStatus(info, stdout, stderr)
	case "uninstall":
		return cmdUninstall(ctx, rest, info, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "genroks-agent: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
}

func cmdScan(ctx context.Context, args []string, info protocol.Agent, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	compact := fs.Bool("compact", false, "print the report on one line")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !privilege.IsAdmin() {
		fmt.Fprintln(stderr, "Note: not running as administrator, so some checks report permission_denied.")
	}
	a := agent.New(state.DefaultPaths(), logging.Discard(), info)
	report := a.Scan(ctx, protocol.UnenrolledDeviceID, protocol.TriggerManual, nil)
	enc := json.NewEncoder(stdout)
	if !*compact {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(report); err != nil {
		fmt.Fprintln(stderr, "genroks-agent:", err)
		return 1
	}
	return 0
}

func cmdInstall(ctx context.Context, args []string, info protocol.Agent, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "Genroks API address, as shown in the install command from Genroks")
	token := fs.String("token", "", "one-time enrollment token from Genroks (starts with gae_)")
	allowHTTP := fs.Bool("allow-insecure-http", false, "allow a plain http server address (local test servers only)")
	reenroll := fs.Bool("reenroll", false, "replace an existing enrollment with a new one")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !privilege.IsAdmin() {
		fmt.Fprintln(stderr, "genroks-agent install needs administrator rights: run it with sudo (Linux, macOS) or from an elevated PowerShell (Windows).")
		return 1
	}
	paths := state.DefaultPaths()
	if err := state.EnsureDir(paths); err != nil {
		fmt.Fprintln(stderr, "genroks-agent: cannot create", paths.Dir+":", err)
		return 1
	}
	log, closeLog := logging.Setup(paths.LogDir, false, false)
	defer closeLog()
	a := agent.New(paths, log, info)

	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(stderr, "genroks-agent: cannot find the running program:", err)
		return 1
	}

	cfg, err := state.LoadConfig(paths)
	enrolled := err == nil
	if enrolled && !*reenroll {
		fmt.Fprintf(stdout, "Already connected to %s as device %s. Updating the program and schedule only (use --reenroll to connect again).\n", cfg.ServerURL, cfg.DeviceID)
	} else {
		if *server == "" || *token == "" {
			fmt.Fprintln(stderr, "genroks-agent install needs --server and --token. Copy the install command from Genroks.")
			return 2
		}
		fmt.Fprintln(stdout, "Connecting this computer to Genroks...")
		cfg, err = a.Enroll(ctx, *server, *token, *allowHTTP)
		if err != nil {
			fmt.Fprintln(stderr, "genroks-agent:", err)
			return 1
		}
		fmt.Fprintf(stdout, "Connected as device %s.\n", cfg.DeviceID)
	}

	// Copy the program before the first run so the schedule points at it.
	if err := install.Install(ctx, install.Options{Paths: paths, Source: self, Log: log, Run: nil}); err != nil {
		fmt.Fprintln(stderr, "genroks-agent: installation failed:", err)
		return 1
	}

	if !enrolled || *reenroll {
		fmt.Fprintln(stdout, "Running the first security check...")
		res, err := a.Run(ctx, agent.RunOptions{ForceScan: true, Trigger: protocol.TriggerInitial})
		switch {
		case err != nil:
			fmt.Fprintln(stderr, "genroks-agent: the first check failed:", err)
		case res.Sent > 0:
			fmt.Fprintln(stdout, "First report sent to Genroks.")
		default:
			fmt.Fprintln(stdout, "First report saved. It will be sent automatically when Genroks can be reached.")
		}
	}
	fmt.Fprintf(stdout, "Done. The agent checks this computer once a day and needs nothing from you.\nProgram: %s\nData: %s\n", paths.Binary, paths.Dir)
	return 0
}

func cmdRun(ctx context.Context, args []string, info protocol.Agent, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scanNow := fs.Bool("scan-now", false, "scan now even if no scan is due")
	verbose := fs.Bool("verbose", false, "also log to the terminal")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !privilege.IsAdmin() {
		fmt.Fprintln(stderr, "genroks-agent run needs administrator rights.")
		return 1
	}
	paths := state.DefaultPaths()
	log, closeLog := logging.Setup(paths.LogDir, *verbose, *verbose)
	defer closeLog()
	trigger := protocol.TriggerScheduled
	if *scanNow {
		trigger = protocol.TriggerManual
	}
	ctx, cancel := context.WithTimeout(ctx, 9*time.Minute)
	defer cancel()
	res, err := agent.New(paths, log, info).Run(ctx, agent.RunOptions{ForceScan: *scanNow, Trigger: trigger})
	if err != nil {
		log.Error("run failed", "error", err)
		return 1
	}
	if *verbose {
		fmt.Fprintf(stderr, "scanned=%v sent=%d pending=%d revoked=%v\n", res.Scanned, res.Sent, res.Pending, res.Revoked)
	}
	return 0
}

func cmdStatus(info protocol.Agent, stdout, stderr io.Writer) int {
	paths := state.DefaultPaths()
	s, err := agent.New(paths, logging.Discard(), info).Status()
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			fmt.Fprintln(stderr, "genroks-agent status needs administrator rights to read the agent's data.")
			return 1
		}
		fmt.Fprintln(stderr, "genroks-agent:", err)
		return 1
	}
	w := func(label, value string) { fmt.Fprintf(stdout, "%-16s %s\n", label+":", value) }
	w("Version", info.Version)
	if s.Config == nil {
		w("Connection", "not connected (run genroks-agent install)")
		return 0
	}
	w("Server", s.Config.ServerURL)
	w("Device", s.Config.DeviceID)
	w("Connected since", s.Config.EnrolledAt.Local().Format(time.RFC1123))
	w("Last scan", when(s.State.LastScanAt))
	w("Next scan", when(s.State.NextScanAt))
	w("Last contact", when(s.State.LastContactAt))
	w("Waiting reports", fmt.Sprint(s.Pending))
	if s.State.Revoked {
		w("State", "revoked in Genroks: the agent is idle")
	}
	if s.State.LastError != "" {
		w("Last problem", strings.TrimSpace(s.State.LastError)+" ("+when(s.State.LastErrorAt)+")")
	}
	w("Program", paths.Binary)
	w("Data", paths.Dir)
	return 0
}

func cmdUninstall(ctx context.Context, args []string, info protocol.Agent, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !privilege.IsAdmin() {
		fmt.Fprintln(stderr, "genroks-agent uninstall needs administrator rights.")
		return 1
	}
	paths := state.DefaultPaths()
	a := agent.New(paths, logging.Discard(), info)
	if err := a.Unenroll(ctx); err != nil {
		fmt.Fprintln(stdout, "Could not tell Genroks about the removal (an administrator can remove the device there):", err)
	}
	if err := install.Uninstall(ctx, install.Options{Paths: paths}); err != nil {
		fmt.Fprintln(stderr, "genroks-agent: removal failed:", err)
		return 1
	}
	fmt.Fprintln(stdout, "The Genroks agent and its data were removed from this computer.")
	return 0
}

func when(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.Local().Format(time.RFC1123)
}
