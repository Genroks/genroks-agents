package collector

// Parsers and rules for macOS. No build tags: they are tested on every OS.

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Genroks/genroks-agents/internal/plist"
	"github.com/Genroks/genroks-agents/internal/protocol"
)

// parseFdesetupStatus reads `fdesetup status`, for example "FileVault is On."
// or "Encryption in progress: Percent completed = 42".
func parseFdesetupStatus(out []byte) Result {
	s := string(out)
	switch {
	case strings.Contains(s, "Encryption in progress"), strings.Contains(s, "Decryption in progress"):
		return Collected(protocol.DiskEncryptionValue{Encrypted: false, Protection: "partial", Method: "filevault"})
	case strings.Contains(s, "FileVault is On"):
		return Collected(protocol.DiskEncryptionValue{Encrypted: true, Protection: "on", Method: "filevault"})
	case strings.Contains(s, "FileVault is Off"):
		// "Deferred enablement appears to be active" may follow. It is still off now.
		return Collected(protocol.DiskEncryptionValue{Encrypted: false, Protection: "off"})
	}
	return Failed(protocol.ReasonParseFailed)
}

var firewallStateRe = regexp.MustCompile(`\(State = (\d+)\)`)

// parseFirewallGlobalState reads `socketfilterfw --getglobalstate`, for
// example "Firewall is enabled. (State = 1)". State 2 blocks all incoming
// connections, which also counts as enabled.
func parseFirewallGlobalState(out []byte) (enabled, ok bool) {
	s := string(out)
	if m := firewallStateRe.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n >= 1, true
	}
	switch {
	case strings.Contains(s, "Firewall is enabled"):
		return true, true
	case strings.Contains(s, "Firewall is disabled"):
		return false, true
	}
	return false, false
}

var (
	screenLockDelayRe = regexp.MustCompile(`screenLock delay is (immediate|(\d+) seconds?)`)
	screenLockOffRe   = regexp.MustCompile(`screenLock is off`)
)

// parseScreenLockStatus reads `sysadminctl -screenLock status`, which logs
// to stderr: "screenLock delay is immediate", "screenLock delay is 300
// seconds" or "screenLock is off".
func parseScreenLockStatus(out []byte) (passwordRequired bool, graceSeconds int, ok bool) {
	s := string(out)
	if m := screenLockDelayRe.FindStringSubmatch(s); m != nil {
		if m[1] == "immediate" {
			return true, 0, true
		}
		n, err := strconv.Atoi(m[2])
		if err != nil {
			return false, 0, false
		}
		return true, n, true
	}
	if screenLockOffRe.MatchString(s) {
		return false, 0, true
	}
	return false, 0, false
}

// parseDefaultsInt parses `defaults read` output for an integer key.
func parseDefaultsInt(out []byte) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// parsePmsetDisplaySleep reads the "displaysleep" line of `pmset -g`
// (minutes, 0 means never).
func parsePmsetDisplaySleep(out []byte) (int, bool) {
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "displaysleep" {
			n, err := strconv.Atoi(f[1])
			if err == nil && n >= 0 {
				return n, true
			}
		}
	}
	return 0, false
}

// macScreenLock holds the facts that decide when a Mac locks.
type macScreenLock struct {
	PasswordRequired bool
	GraceSeconds     int
	ScreenSaverIdle  *int // seconds, 0 means never
	DisplaySleepMin  *int // minutes, 0 means never
}

// macScreenLockValue: a Mac locks when the screen saver starts or the
// display sleeps, whichever comes first, and asks for the password after
// the grace delay.
func macScreenLockValue(m macScreenLock) protocol.ScreenLockValue {
	var timeout *int
	consider := func(s int) {
		if s > 0 && (timeout == nil || s < *timeout) {
			timeout = ptr(s)
		}
	}
	if m.ScreenSaverIdle != nil {
		consider(*m.ScreenSaverIdle)
	}
	if m.DisplaySleepMin != nil {
		consider(*m.DisplaySleepMin * 60)
	}
	v := protocol.ScreenLockValue{
		Enabled:          m.PasswordRequired && timeout != nil,
		Mechanism:        ptr(protocol.MechanismIdleLock),
		TimeoutSeconds:   timeout,
		PasswordRequired: ptr(m.PasswordRequired),
	}
	if m.PasswordRequired {
		v.GraceSeconds = ptr(m.GraceSeconds)
	}
	return v
}

// macUpdatesValue applies the Software Update preferences. Values pushed by
// an MDM profile (managed) win over local ones. Missing keys take the macOS
// defaults: check, download and security responses on, installing macOS
// updates automatically off.
func macUpdatesValue(local, managed plist.Dict, history []any) protocol.OSUpdatesValue {
	get := func(key string, def bool) bool {
		if managed != nil {
			if b := managed.Bool(key); b != nil {
				return *b
			}
		}
		if local != nil {
			if b := local.Bool(key); b != nil {
				return *b
			}
		}
		return def
	}
	auto := get("AutomaticCheckEnabled", true) &&
		get("AutomaticDownload", true) &&
		get("AutomaticallyInstallMacOSUpdates", false) &&
		get("CriticalUpdateInstall", true)

	v := protocol.OSUpdatesValue{AutoUpdatesEnabled: ptr(auto)}
	if local != nil {
		if n := local.Int("LastRecommendedUpdatesAvailable"); n != nil && *n >= 0 {
			v.PendingUpdates = ptr(int(*n))
		} else if a, ok := local["RecommendedUpdates"].([]any); ok {
			v.PendingUpdates = ptr(len(a))
		}
		if t := local.Time("LastSuccessfulDate"); t != nil {
			u := t.UTC()
			v.LastUpdateCheckAt = &u
		}
	}
	v.LastUpdateInstalledAt = lastSoftwareUpdateInstall(history)
	return v
}

// lastSoftwareUpdateInstall finds the newest install done by softwareupdated
// (macOS and security updates) in InstallHistory.plist entries.
func lastSoftwareUpdateInstall(history []any) *time.Time {
	var last *time.Time
	for _, e := range history {
		d, ok := e.(plist.Dict)
		if !ok || d.String("processName") != "softwareupdated" {
			continue
		}
		if t := d.Time("date"); t != nil && (last == nil || t.After(*last)) {
			u := t.UTC()
			last = &u
		}
	}
	return last
}

// macProducts are third-party products recognised on macOS. Install paths
// and process names come from vendor documentation and must be confirmed on
// real devices (see docs/checks.md).
var macProducts = []knownProduct{
	{Name: "Microsoft Defender", Vendor: "Microsoft", Kind: protocol.KindBoth,
		Paths: []string{"/Applications/Microsoft Defender.app"}, Processes: []string{"wdavdaemon", "wdavdaemon_enterprise"}},
	{Name: "CrowdStrike Falcon", Vendor: "CrowdStrike", Kind: protocol.KindEDR,
		Paths: []string{"/Applications/Falcon.app"}, Processes: []string{"falcond", "com.crowdstrike.falcon.agent"}},
	{Name: "SentinelOne", Vendor: "SentinelOne", Kind: protocol.KindEDR,
		Paths: []string{"/Applications/SentinelOne"}, Processes: []string{"sentineld"}},
	{Name: "Sophos Endpoint", Vendor: "Sophos", Kind: protocol.KindBoth,
		Paths: []string{"/Applications/Sophos/Sophos Endpoint.app"}, Processes: []string{"sophosscand"}},
	{Name: "Malwarebytes", Vendor: "Malwarebytes", Kind: protocol.KindAV,
		Paths: []string{"/Applications/Malwarebytes.app"}, Processes: []string{"rtprotectiondaemon"}},
	{Name: "ESET Endpoint Security", Vendor: "ESET", Kind: protocol.KindAV,
		Paths: []string{"/Applications/ESET Endpoint Security.app", "/Applications/ESET Endpoint Antivirus.app"}, Processes: []string{"esets_daemon"}},
	{Name: "Bitdefender Endpoint Security", Vendor: "Bitdefender", Kind: protocol.KindAV,
		Paths: []string{"/Applications/Endpoint Security for Mac.app"}, Processes: []string{"bdldaemon"}},
}

// processNames turns `ps -axo comm=` output (full paths on macOS) into a set
// of lowercase executable names. The set stays in memory and is never sent.
func processNames(out []byte) map[string]bool {
	names := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		names[strings.ToLower(filepath.Base(line))] = true
	}
	return names
}

// xprotectProduct reports Apple's built-in XProtect. It is always on and
// cannot be switched off by a user, but the agent cannot observe its state,
// so running and real-time protection stay unknown.
func xprotectProduct(definitionsUpdated *time.Time, now time.Time) protocol.ProtectionProduct {
	p := protocol.ProtectionProduct{Name: "XProtect", Vendor: "Apple", Kind: protocol.KindAV, Builtin: true}
	if definitionsUpdated != nil {
		p.SignatureAgeDays = ptr(daysSince(*definitionsUpdated, now))
	}
	return p
}
