//go:build darwin

package collector

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/Genroks/genroks-agents/internal/plist"
	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
)

func platformAllowlist() runner.Allowlist {
	return runner.Allowlist{
		"fdesetup":       {"/usr/bin/fdesetup"},
		"socketfilterfw": {"/usr/libexec/ApplicationFirewall/socketfilterfw"},
		"launchctl":      {"/bin/launchctl"},
		"pmset":          {"/usr/bin/pmset"},
		"plutil":         {"/usr/bin/plutil"},
		"ps":             {"/bin/ps"},
		"stat":           {"/usr/bin/stat"},
		"ioreg":          {"/usr/sbin/ioreg"},
	}
}

func platformCollectors() []Collector {
	return []Collector{
		Func{protocol.CheckDiskEncryption, "1", diskEncryptionMac},
		Func{protocol.CheckScreenLock, "1", screenLockMac},
		Func{protocol.CheckFirewall, "1", firewallMac},
		Func{protocol.CheckEndpointProtection, "1", endpointProtectionMac},
		Func{protocol.CheckOSUpdates, "1", osUpdatesMac},
	}
}

func diskEncryptionMac(ctx context.Context, env *Env) Result {
	out, err := env.Run.Run(ctx, runner.Cmd{Name: "fdesetup", Args: []string{"status"}})
	if err != nil {
		return FromError(err)
	}
	if out.ExitCode != 0 {
		return Failed(protocol.ReasonCommandFailed)
	}
	return parseFdesetupStatus(out.Stdout)
}

func firewallMac(ctx context.Context, env *Env) Result {
	out, err := env.Run.Run(ctx, runner.Cmd{Name: "socketfilterfw", Args: []string{"--getglobalstate"}})
	if err != nil {
		return FromError(err)
	}
	enabled, ok := parseFirewallGlobalState(append(out.Stdout, out.Stderr...))
	if !ok {
		return Failed(protocol.ReasonParseFailed)
	}
	return Collected(protocol.FirewallValue{Enabled: enabled, Provider: protocol.FirewallMacOS})
}

// asConsoleUser runs a tool inside the signed-in user's login session.
// launchctl asuser enters the user's session and sudo -u drops to the user,
// which is how macOS administration tools read per-user settings as root.
func asConsoleUser(ctx context.Context, env *Env, uid string, tool string, args ...string) (runner.Output, error) {
	if !env.IsRoot {
		return runner.Output{}, errDenied
	}
	full := append([]string{"asuser", uid, "/usr/bin/sudo", "-n", "-H", "-u", "#" + uid, "--", tool}, args...)
	return env.Run.Run(ctx, runner.Cmd{Name: "launchctl", Args: full})
}

func screenLockMac(ctx context.Context, env *Env) Result {
	u, err := env.Console(ctx)
	if err != nil {
		return FromError(err)
	}
	if u == nil {
		return Unavailable(protocol.ReasonNoUserSession)
	}
	out, err := asConsoleUser(ctx, env, u.UID, "/usr/sbin/sysadminctl", "-screenLock", "status")
	if err != nil {
		return FromError(err)
	}
	required, grace, ok := parseScreenLockStatus(append(out.Stdout, out.Stderr...))
	if !ok {
		return Failed(protocol.ReasonParseFailed)
	}
	m := macScreenLock{PasswordRequired: required, GraceSeconds: grace}

	if o, err := asConsoleUser(ctx, env, u.UID, "/usr/bin/defaults", "-currentHost", "read", "com.apple.screensaver", "idleTime"); err == nil && o.ExitCode == 0 {
		if n, ok := parseDefaultsInt(o.Stdout); ok {
			m.ScreenSaverIdle = &n
		}
	}
	if o, err := env.Run.Run(ctx, runner.Cmd{Name: "pmset", Args: []string{"-g"}}); err == nil && o.ExitCode == 0 {
		if n, ok := parsePmsetDisplaySleep(o.Stdout); ok {
			m.DisplaySleepMin = &n
		}
	}
	return Collected(macScreenLockValue(m))
}

// readPlist reads an XML or binary property list, converting binary ones
// with plutil (read-only: the result goes to stdout).
func readPlist(ctx context.Context, env *Env, path string) (plist.Dict, []any, error) {
	data, err := env.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	if plist.IsBinary(data) {
		out, err := env.Run.Run(ctx, runner.Cmd{Name: "plutil", Args: []string{"-convert", "xml1", "-o", "-", path}})
		if err != nil {
			return nil, nil, err
		}
		if out.ExitCode != 0 {
			return nil, nil, errors.New("plutil failed")
		}
		data = out.Stdout
	}
	v, err := plist.ParseValue(data)
	if err != nil {
		return nil, nil, err
	}
	switch t := v.(type) {
	case plist.Dict:
		return t, nil, nil
	case []any:
		return nil, t, nil
	}
	return nil, nil, errors.New("unexpected plist root")
}

func osUpdatesMac(ctx context.Context, env *Env) Result {
	local, _, err := readPlist(ctx, env, "/Library/Preferences/com.apple.SoftwareUpdate.plist")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		if errors.Is(err, context.DeadlineExceeded) {
			return TimedOut()
		}
		return FromError(err)
	}
	managed, _, _ := readPlist(ctx, env, "/Library/Managed Preferences/com.apple.SoftwareUpdate.plist")
	_, history, _ := readPlist(ctx, env, "/Library/Receipts/InstallHistory.plist")
	return Collected(macUpdatesValue(local, managed, history))
}

func endpointProtectionMac(ctx context.Context, env *Env) Result {
	out, err := env.Run.Run(ctx, runner.Cmd{Name: "ps", Args: []string{"-axo", "comm="}})
	if err != nil {
		return FromError(err)
	}
	running := processNames(out.Stdout)
	products := detectProducts(macProducts, running, env.exists, env.modTime, env.Now())

	// XProtect definitions live in one of two places depending on the macOS
	// version. The newest one is the definitions date.
	var newest *time.Time
	for _, p := range []string{
		"/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
		"/var/protected/xprotect/XProtect.bundle/Contents/Info.plist",
	} {
		if t := env.modTime(p); t != nil && (newest == nil || t.After(*newest)) {
			newest = t
		}
	}
	if newest != nil {
		products = append([]protocol.ProtectionProduct{xprotectProduct(newest, env.Now())}, products...)
	}
	return Collected(protocol.EndpointProtectionValue{Products: products})
}
