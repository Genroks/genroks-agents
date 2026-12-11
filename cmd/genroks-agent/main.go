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
	"path/filepath"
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
	"github.com/Genroks/genroks-agents/internal/ui"
	"github.com/Genroks/genroks-agents/internal/version"
)

const usage = `genroks-agent: read-only security checks for Genroks

Usage:
  genroks-agent <command> [options]

Commands:
  scan        Run every check now and print the report. Nothing is sent.
              Options: [--summary] for a readable summary instead of JSON
  install     Install the agent and connect this computer to Genroks.
              Options: --server URL --token TOKEN [--reenroll]
  status      Show the connection, the last check and waiting reports.
  run         Do what is due: send, check, heartbeat. The OS runs this hourly.
              Options: [--scan-now]
  uninstall   Remove the agent, its schedule and its local data.
  version     Print the version.

install, run and uninstall need administrator rights (sudo on Linux and
macOS, an elevated PowerShell on Windows). scan works without them but
reads fewer settings.
`

const tagline = "Read-only security checks for Genroks"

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

// selfCommand is how a person runs the installed agent in a terminal.
func selfCommand(paths state.Paths) string {
	if runtime.GOOS == "windows" {
		return `& "` + paths.Binary + `"`
	}
	return "sudo genroks-agent"
}

func adminHint() string {
	if runtime.GOOS == "windows" {
		return `Open PowerShell with "Run as administrator" and run it again.`
	}
	return "Run it again with sudo."
}

func cmdScan(ctx context.Context, args []string, info protocol.Agent, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	compact := fs.Bool("compact", false, "print the report on one line")
	summary := fs.Bool("summary", false, "print a readable summary instead of the JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	admin := privilege.IsAdmin()
	a := agent.New(state.DefaultPaths(), logging.Discard(), info)
	if *summary {
		out := ui.New(stdout)
		out.Banner(info.Version, "What the agent reports for this computer. Nothing is sent now.")
		finish := out.Start("Reading the security settings…")
		report := a.Scan(ctx, protocol.UnenrolledDeviceID, protocol.TriggerManual, nil)
		finish("ok", "Settings read", fmt.Sprintf("%d of %d", collectedCount(report), len(report.Observations)))
		out.Blank()
		out.Section("Computer")
		d := report.Device
		out.Field("Name", d.Hostname)
		out.Field("Model", strings.TrimSpace(d.Manufacturer+" "+d.Model))
		out.Field("System", strings.TrimSpace(fmt.Sprintf("%s %s %s", d.OS.Name, d.OS.Version, d.OS.Arch)))
		if d.SerialNumber != "" {
			out.Field("Serial number", d.SerialNumber)
		}
		out.Blank()
		out.Section("Security settings")
		out.Report(report)
		out.Blank()
		out.Hint("Genroks compares these with your company's requirements.")
		out.Hint("Run without --summary to see the exact report.")
		if !admin {
			out.Hint("Not running as administrator, so some settings could not be read.")
		}
		out.Blank()
		return 0
	}
	if !admin {
		fmt.Fprintln(stderr, "Note: not running as administrator, so some checks report permission_denied.")
	}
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

func collectedCount(r protocol.Report) int {
	n := 0
	for _, o := range r.Observations {
		if o.Status == protocol.StatusCollected {
			n++
		}
	}
	return n
}

func cmdInstall(ctx context.Context, args []string, info protocol.Agent, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "Genroks API address, as shown in the install command from Genroks")
	token := fs.String("token", "", "one-time enrollment token from Genroks (starts with gae_)")
	allowHTTP := fs.Bool("allow-insecure-http", false, "allow a plain http server address (local test servers only)")
	reenroll := fs.Bool("reenroll", false, "replace an existing enrollment with a new one")
	noBanner := fs.Bool("no-banner", false, "do not print the title (the install scripts print it)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	out := ui.New(stdout)
	if !*noBanner {
		out.Banner(info.Version, tagline)
	}
	if !privilege.IsAdmin() {
		out.Fail("Administrator rights needed", "")
		out.Hint(adminHint())
		return 1
	}
	paths := state.DefaultPaths()
	if err := state.EnsureDir(paths); err != nil {
		out.Fail("Cannot create "+paths.Dir, "")
		out.Hint(err.Error())
		return 1
	}
	log, closeLog := logging.Setup(paths.LogDir, false, false)
	defer closeLog()
	a := agent.New(paths, log, info)

	self, err := os.Executable()
	if err != nil {
		out.Fail("Cannot find the running program", "")
		out.Hint(err.Error())
		return 1
	}

	cfg, err := state.LoadConfig(paths)
	enrolled := err == nil
	connect := !enrolled || *reenroll
	if connect {
		if *server == "" || *token == "" {
			out.Fail("The server address and token are missing", "")
			out.Hint("Copy the install command from Genroks: Endpoint agents, Install agent.")
			return 2
		}
		finish := out.Start("Connecting to Genroks…")
		cfg, err = a.Enroll(ctx, *server, *token, *allowHTTP)
		if err != nil {
			finish("fail", "Could not connect to Genroks", "")
			out.Hint(err.Error())
			return 1
		}
		finish("ok", "Connected to Genroks", "device "+cfg.DeviceID)
	} else {
		out.Done("Already connected to Genroks", "device "+cfg.DeviceID)
	}

	// Copy the program before the first run so the schedule points at it.
	finish := out.Start("Installing…")
	if err := install.Install(ctx, install.Options{Paths: paths, Source: self, Log: log, Run: nil}); err != nil {
		finish("fail", "Installation failed", "")
		out.Hint(err.Error())
		return 1
	}
	if connect {
		finish("ok", "Installed, checks once a day", paths.Binary)
	} else {
		finish("ok", "Updated, checks once a day", "version "+info.Version)
	}

	var report *protocol.Report
	if connect {
		finish := out.Start("Running the first security check…")
		res, err := a.Run(ctx, agent.RunOptions{ForceScan: true, Trigger: protocol.TriggerInitial})
		switch {
		case err != nil:
			finish("warn", "The first check did not run", "the next one runs within the hour")
			out.Hint(err.Error())
		case res.Report == nil:
			finish("warn", "The first check did not run", "the next one runs within the hour")
		case res.Sent > 0:
			report = res.Report
			finish("ok", "First check sent to Genroks", fmt.Sprintf("%d of %d settings read", collectedCount(*report), len(report.Observations)))
		default:
			report = res.Report
			finish("warn", "First check saved", "it is sent when Genroks can be reached")
		}
	}

	if report != nil {
		out.Blank()
		out.Section("What Genroks received")
		out.Report(*report)
		out.Blank()
		out.Hint("Genroks compares these settings with your company's requirements.")
	}
	out.Blank()
	out.Line("All set. This computer is checked once a day, nothing else to do.")
	out.Hint("The agent only reads settings: it changes nothing and has no window.")
	out.Blank()
	cmd := selfCommand(paths)
	out.Command("Status", cmd+" status")
	out.Command("See a check", cmd+" scan --summary")
	out.Command("Remove", cmd+" uninstall")
	out.Blank()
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
	out := ui.New(stdout)
	out.Banner(info.Version, "")
	s, err := agent.New(paths, logging.Discard(), info).Status()
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			out.Fail("Administrator rights needed to read the agent's data", "")
			out.Hint(adminHint())
			return 1
		}
		fmt.Fprintln(stderr, "genroks-agent:", err)
		return 1
	}
	if s.Config == nil {
		out.Status("warn", "Not connected to Genroks")
		out.Hint("Install it with the command from Genroks: Endpoint agents, Install agent.")
		out.Blank()
		return 0
	}
	switch {
	case s.State.Revoked:
		out.Status("fail", "Revoked in Genroks: this computer no longer reports")
	case s.State.LastError != "" && s.State.LastErrorAt != nil && (s.State.LastContactAt == nil || s.State.LastErrorAt.After(*s.State.LastContactAt)):
		out.Status("warn", "Connected, but the last contact failed")
	default:
		out.Status("ok", "Connected to Genroks")
	}
	out.Blank()
	out.Field("Server", s.Config.ServerURL)
	out.Field("Device", s.Config.DeviceID)
	out.Field("Connected since", when(&s.Config.EnrolledAt))
	out.Field("Last check", when(s.State.LastScanAt))
	out.Field("Next check", when(s.State.NextScanAt))
	out.Field("Last contact", when(s.State.LastContactAt))
	out.Field("Waiting reports", fmt.Sprint(s.Pending))
	if s.State.LastError != "" {
		out.Field("Last problem", strings.TrimSpace(s.State.LastError)+" ("+when(s.State.LastErrorAt)+")")
	}
	out.Blank()
	out.Field("Program", paths.Binary)
	out.Field("Data", paths.Dir)
	out.Field("Log", filepath.Join(paths.LogDir, "agent.log"))
	out.Blank()
	return 0
}

func cmdUninstall(ctx context.Context, args []string, info protocol.Agent, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	out := ui.New(stdout)
	out.Banner(info.Version, "")
	if !privilege.IsAdmin() {
		out.Fail("Administrator rights needed", "")
		out.Hint(adminHint())
		return 1
	}
	paths := state.DefaultPaths()
	if _, err := state.LoadConfig(paths); err == nil {
		finish := out.Start("Telling Genroks…")
		if err := agent.New(paths, logging.Discard(), info).Unenroll(ctx); err != nil {
			finish("warn", "Could not reach Genroks", "an administrator can revoke this computer there")
		} else {
			finish("ok", "Genroks knows this computer no longer reports", "")
		}
	}
	finish := out.Start("Removing the agent…")
	if err := install.Uninstall(ctx, install.Options{Paths: paths}); err != nil {
		finish("fail", "Removal failed", "")
		out.Hint(err.Error())
		return 1
	}
	finish("ok", "Removed the schedule, the program and its data", "")
	out.Blank()
	out.Line("The Genroks agent is no longer on this computer.")
	out.Blank()
	return 0
}

// when formats a time for people: "11 Dec 2026, 15:02 (2 h ago)".
func when(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "never"
	}
	return t.Local().Format("2 Jan 2006, 15:04") + " (" + relative(*t, time.Now()) + ")"
}

func relative(t, now time.Time) string {
	d := now.Sub(t)
	future := d < 0
	if future {
		d = -d
	}
	var s string
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		s = fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		s = fmt.Sprintf("%d h", int(d.Hours()))
	default:
		s = fmt.Sprintf("%d days", int(d.Hours()/24))
	}
	if future {
		return "in " + s
	}
	return s + " ago"
}
