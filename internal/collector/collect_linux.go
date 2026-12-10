//go:build linux

package collector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
)

func platformAllowlist() runner.Allowlist {
	both := func(name string) []string {
		return []string{"/usr/bin/" + name, "/bin/" + name, "/usr/sbin/" + name, "/sbin/" + name}
	}
	return runner.Allowlist{
		"lsblk":        both("lsblk"),
		"loginctl":     both("loginctl"),
		"getent":       both("getent"),
		"gsettings":    both("gsettings"),
		"ufw":          both("ufw"),
		"firewall-cmd": both("firewall-cmd"),
		"nft":          both("nft"),
		"iptables":     both("iptables"),
		"apt-config":   both("apt-config"),
		"apt-get":      both("apt-get"),
	}
}

func platformCollectors() []Collector {
	return []Collector{
		Func{protocol.CheckDiskEncryption, "2", diskEncryptionLinux},
		Func{protocol.CheckScreenLock, "1", screenLockLinux},
		Func{protocol.CheckFirewall, "1", firewallLinux},
		Func{protocol.CheckEndpointProtection, "1", endpointProtectionLinux},
		Func{protocol.CheckOSUpdates, "1", osUpdatesLinux},
	}
}

func diskEncryptionLinux(ctx context.Context, env *Env) Result {
	out, err := env.Run.Run(ctx, runner.Cmd{Name: "lsblk", Args: []string{"-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINTS"}})
	if err == nil && out.ExitCode != 0 {
		// util-linux before 2.37 has no MOUNTPOINTS column.
		out, err = env.Run.Run(ctx, runner.Cmd{Name: "lsblk", Args: []string{"-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT"}})
	}
	if err != nil {
		return FromError(err)
	}
	if out.ExitCode != 0 {
		return Failed(protocol.ReasonCommandFailed)
	}
	return parseLsblk(out.Stdout)
}

// screenLockLinux reads the idle lock of the signed-in user's desktop:
// KDE from its config files, GNOME and GNOME-based desktops through gsettings.
func screenLockLinux(ctx context.Context, env *Env) Result {
	u, err := env.Console(ctx)
	if err != nil {
		return FromError(err)
	}
	if u == nil {
		return Unavailable(protocol.ReasonNoUserSession)
	}
	uid, err1 := strconv.ParseUint(u.UID, 10, 32)
	gid, err2 := strconv.ParseUint(u.GID, 10, 32)
	if err1 != nil || err2 != nil || u.Home == "" {
		return Failed(protocol.ReasonUnexpected)
	}

	kdeFile := filepath.Join(u.Home, ".config", "kscreenlockerrc")
	if strings.Contains(u.Desktop, "kde") || strings.Contains(u.Desktop, "plasma") || env.exists(kdeFile) {
		sys, _ := env.ReadFile("/etc/xdg/kscreenlockerrc")
		usr, err := env.ReadFile(kdeFile)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return FromError(err)
		}
		return Collected(kdeScreenLock(sys, usr))
	}

	// gsettings must run as the user to see the user's dconf database.
	var as *runner.Credential
	if env.IsRoot {
		as = &runner.Credential{UID: uint32(uid), GID: uint32(gid)}
	} else if uint64(os.Getuid()) != uid {
		return Denied()
	}
	runtimeDir := fmt.Sprintf("/run/user/%d", uid)
	userEnv := []string{
		"HOME=" + u.Home,
		"USER=" + u.Name,
		"LOGNAME=" + u.Name,
		"XDG_RUNTIME_DIR=" + runtimeDir,
		"DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtimeDir + "/bus",
	}
	get := func(schema, key string) ([]byte, error) {
		out, err := env.Run.Run(ctx, runner.Cmd{Name: "gsettings", Args: []string{"get", schema, key}, AsUser: as, Env: userEnv})
		if err != nil {
			return nil, err
		}
		if out.ExitCode != 0 {
			return nil, errNoSchema
		}
		return out.Stdout, nil
	}

	var s gnomeSettings
	lockOut, err := get("org.gnome.desktop.screensaver", "lock-enabled")
	if err != nil {
		if errors.Is(err, errNoSchema) || errors.Is(err, runner.ErrNotFound) {
			return Unsupported(protocol.ReasonConfiguration) // not a GNOME based desktop
		}
		return FromError(err)
	}
	idleOut, err := get("org.gnome.desktop.session", "idle-delay")
	if err != nil {
		return FromError(err)
	}
	delayOut, err := get("org.gnome.desktop.screensaver", "lock-delay")
	if err != nil {
		return FromError(err)
	}
	var ok1, ok2, ok3 bool
	s.LockEnabled, ok1 = parseGBool(lockOut)
	s.IdleDelaySeconds, ok2 = parseGUint(idleOut)
	s.LockDelaySeconds, ok3 = parseGUint(delayOut)
	if !ok1 || !ok2 || !ok3 {
		return Failed(protocol.ReasonParseFailed)
	}
	if out, err := get("org.gnome.desktop.lockdown", "disable-lock-screen"); err == nil {
		s.LockScreenBlocked, _ = parseGBool(out)
	}
	return Collected(gnomeScreenLock(s))
}

var errNoSchema = errors.New("gsettings key not available")

// firewallLinux checks the common front ends first (ufw, firewalld), then
// whether nftables or iptables drop incoming traffic by default.
func firewallLinux(ctx context.Context, env *Env) Result {
	if !env.IsRoot {
		return Denied() // every Linux firewall tool needs root to report state
	}
	installed := ""

	if out, err := env.Run.Run(ctx, runner.Cmd{Name: "ufw", Args: []string{"status"}}); err == nil {
		installed = protocol.FirewallUFW
		if active, ok := parseUFWStatus(out.Stdout); ok && active {
			return Collected(protocol.FirewallValue{Enabled: true, Provider: protocol.FirewallUFW})
		}
	} else if !errors.Is(err, runner.ErrNotFound) {
		return FromError(err)
	}

	if out, err := env.Run.Run(ctx, runner.Cmd{Name: "firewall-cmd", Args: []string{"--state"}}); err == nil {
		if installed == "" {
			installed = protocol.FirewallD
		}
		if out.ExitCode == 0 && strings.TrimSpace(string(out.Stdout)) == "running" {
			return Collected(protocol.FirewallValue{Enabled: true, Provider: protocol.FirewallD})
		}
	} else if !errors.Is(err, runner.ErrNotFound) {
		return FromError(err)
	}

	if out, err := env.Run.Run(ctx, runner.Cmd{Name: "nft", Args: []string{"-j", "list", "ruleset"}}); err == nil && out.ExitCode == 0 {
		if drops, perr := nftFiltersInput(out.Stdout); perr == nil && drops {
			return Collected(protocol.FirewallValue{Enabled: true, Provider: protocol.FirewallNFT})
		}
	} else if err != nil && !errors.Is(err, runner.ErrNotFound) {
		return FromError(err)
	}

	if out, err := env.Run.Run(ctx, runner.Cmd{Name: "iptables", Args: []string{"-S", "INPUT"}}); err == nil && out.ExitCode == 0 {
		if iptablesInputPolicyDrops(out.Stdout) {
			return Collected(protocol.FirewallValue{Enabled: true, Provider: protocol.FirewallIPT})
		}
	} else if err != nil && !errors.Is(err, runner.ErrNotFound) {
		return FromError(err)
	}

	if installed == "" {
		installed = protocol.FirewallNone
	}
	return Collected(protocol.FirewallValue{Enabled: false, Provider: installed})
}

// endpointProtectionLinux matches a fixed list of products against install
// paths and running process names. Process names are compared in memory and
// never stored or sent.
func endpointProtectionLinux(ctx context.Context, env *Env) Result {
	comms, err := env.Glob("/proc/[0-9]*/comm")
	if err != nil {
		return Failed(protocol.ReasonUnexpected)
	}
	running := map[string]bool{}
	for _, f := range comms {
		if ctx.Err() != nil {
			return TimedOut()
		}
		b, err := env.ReadFile(f)
		if err != nil {
			continue // the process exited
		}
		running[strings.ToLower(strings.TrimSpace(string(b)))] = true
	}
	products := detectProducts(linuxProducts, running, env.exists, env.modTime, env.Now())
	return Collected(protocol.EndpointProtectionValue{Products: products})
}

// osUpdatesLinux supports Debian and Ubuntu (apt). Other families report
// unsupported until they are implemented.
func osUpdatesLinux(ctx context.Context, env *Env) Result {
	if !env.exists("/usr/bin/apt-get") {
		return Unsupported(protocol.ReasonConfiguration)
	}
	v := protocol.OSUpdatesValue{}

	if out, err := env.Run.Run(ctx, runner.Cmd{Name: "apt-config", Args: []string{"dump"}}); err == nil && out.ExitCode == 0 {
		cfg := parseAptConfig(out.Stdout)
		auto := env.exists("/usr/bin/unattended-upgrade") &&
			aptPeriodicOn(cfg["APT::Periodic::Update-Package-Lists"]) &&
			aptPeriodicOn(cfg["APT::Periodic::Unattended-Upgrade"])
		v.AutoUpdatesEnabled = &auto
	} else if err != nil && errors.Is(err, context.DeadlineExceeded) {
		return TimedOut()
	}

	// A simulation reads the local package lists only. It never changes anything.
	if out, err := env.Run.Run(ctx, runner.Cmd{Name: "apt-get", Args: []string{"-s", "-q", "-o", "Debug::NoLocking=true", "dist-upgrade"}}); err == nil && out.ExitCode == 0 {
		total, sec := parseAptSimulation(out.Stdout)
		v.PendingUpdates, v.PendingSecurityUpdates = &total, &sec
	} else if err != nil && errors.Is(err, context.DeadlineExceeded) {
		return TimedOut()
	}

	switch {
	case env.exists("/var/run/reboot-required"):
		v.RebootPending = ptr(true)
	case env.exists("/usr/share/update-notifier/notify-reboot-required"):
		// The hook that writes the flag file is installed, so no file means no reboot needed.
		v.RebootPending = ptr(false)
	}

	v.LastUpdateCheckAt = env.modTime("/var/lib/apt/periodic/update-success-stamp")
	if v.LastUpdateCheckAt == nil {
		v.LastUpdateCheckAt = env.modTime("/var/cache/apt/pkgcache.bin")
	}
	for _, f := range []string{"/var/log/dpkg.log", "/var/log/dpkg.log.1"} {
		if data, err := env.ReadFile(f); err == nil {
			if t := lastDpkgUpgrade(data, time.Local); t != nil {
				v.LastUpdateInstalledAt = t
				break
			}
		}
	}
	return Collected(v)
}
