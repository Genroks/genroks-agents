package collector

// Parsers for Linux tool output. No build tags: they are tested on every OS.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Genroks/genroks-agents/internal/protocol"
)

// ---------- disk encryption (lsblk) ----------

type lsblkNode struct {
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	FSType      *string     `json:"fstype"`
	Mountpoint  *string     `json:"mountpoint"`
	Mountpoints []*string   `json:"mountpoints"`
	Children    []lsblkNode `json:"children"`
}

func (n lsblkNode) mounts() []string {
	var out []string
	for _, m := range n.Mountpoints {
		if m != nil && *m != "" {
			out = append(out, *m)
		}
	}
	if n.Mountpoint != nil && *n.Mountpoint != "" {
		out = append(out, *n.Mountpoint)
	}
	return out
}

// isDataMount keeps mounts that hold system or user data. Boot partitions are
// never encrypted in a standard full disk encryption setup, and removable or
// temporary mounts are out of scope for this check.
func isDataMount(m string) bool {
	if !strings.HasPrefix(m, "/") {
		return false // [SWAP] and similar
	}
	switch m {
	case "/boot", "/boot/efi", "/efi":
		return false
	}
	for _, p := range []string{"/boot/", "/snap/", "/media/", "/mnt/", "/run/", "/var/snap/"} {
		if strings.HasPrefix(m, p) {
			return false
		}
	}
	return true
}

// parseLsblk interprets `lsblk -J -o NAME,TYPE,FSTYPE,MOUNTPOINTS` (or the
// older MOUNTPOINT column). A data mount counts as encrypted when a device
// mapper crypt layer sits between it and the disk, which covers LUKS, plain
// dm-crypt, LVM on LUKS and LUKS on LVM.
func parseLsblk(data []byte) Result {
	var doc struct {
		BlockDevices []lsblkNode `json:"blockdevices"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return Failed(protocol.ReasonParseFailed)
	}

	seen := map[string]protocol.Volume{}
	rootFound, rootEnc, rootLuks := false, false, false

	var walk func(n lsblkNode, crypt, luks bool)
	walk = func(n lsblkNode, crypt, luks bool) {
		if n.Type == "loop" || n.Type == "rom" {
			return
		}
		crypt = crypt || n.Type == "crypt"
		luks = luks || (n.FSType != nil && *n.FSType == "crypto_LUKS")
		for _, m := range n.mounts() {
			if !isDataMount(m) {
				continue
			}
			seen[m] = protocol.Volume{Mount: m, Encrypted: crypt}
			if m == "/" {
				rootFound, rootEnc, rootLuks = true, crypt, luks
			}
		}
		for _, c := range n.Children {
			walk(c, crypt, luks)
		}
	}
	for _, d := range doc.BlockDevices {
		walk(d, false, false)
	}
	if !rootFound {
		// Containers, live systems, ZFS on root and other layouts we do not
		// recognise. We never guess "not encrypted".
		return Unsupported(protocol.ReasonConfiguration)
	}

	volumes := make([]protocol.Volume, 0, len(seen))
	anyEnc, allEnc := false, true
	for _, v := range seen {
		volumes = append(volumes, v)
		anyEnc = anyEnc || v.Encrypted
		allEnc = allEnc && v.Encrypted
	}
	sort.Slice(volumes, func(i, j int) bool { return volumes[i].Mount < volumes[j].Mount })
	if len(volumes) > 16 {
		volumes = volumes[:16]
	}

	value := protocol.DiskEncryptionValue{Encrypted: rootEnc, Volumes: volumes}
	switch {
	case rootEnc && allEnc:
		value.Protection = "on"
	case anyEnc:
		value.Protection = "partial"
	default:
		value.Protection = "off"
	}
	if rootEnc {
		value.Method = "dm-crypt"
		if rootLuks {
			value.Method = "luks"
		}
	}
	return Collected(value)
}

// ---------- firewall ----------

// parseUFWStatus reads the first line of `ufw status` (LC_ALL=C).
func parseUFWStatus(out []byte) (active, ok bool) {
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if after, found := strings.CutPrefix(line, "Status:"); found {
			switch strings.TrimSpace(after) {
			case "active":
				return true, true
			case "inactive":
				return false, true
			}
		}
	}
	return false, false
}

// nftFiltersInput reports whether `nft -j list ruleset` contains a base
// chain on the input hook whose default policy drops traffic.
func nftFiltersInput(data []byte) (bool, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return false, err
	}
	for _, item := range doc.Nftables {
		raw, ok := item["chain"]
		if !ok {
			continue
		}
		var chain struct {
			Hook   string `json:"hook"`
			Policy string `json:"policy"`
		}
		if err := json.Unmarshal(raw, &chain); err != nil {
			continue
		}
		if chain.Hook == "input" && chain.Policy == "drop" {
			return true, nil
		}
	}
	return false, nil
}

// iptablesInputPolicyDrops reads `iptables -S INPUT`.
func iptablesInputPolicyDrops(out []byte) bool {
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "-P" && f[1] == "INPUT" {
			return f[2] == "DROP" || f[2] == "REJECT"
		}
	}
	return false
}

// ---------- screen lock ----------

// parseGBool parses `gsettings get` output for a boolean key.
func parseGBool(out []byte) (bool, bool) {
	switch strings.TrimSpace(string(out)) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// parseGUint parses `gsettings get` output such as "uint32 300".
func parseGUint(out []byte) (int, bool) {
	s := strings.TrimSpace(string(out))
	s = strings.TrimPrefix(s, "uint32 ")
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// gnomeSettings are the GNOME keys that decide the idle lock.
type gnomeSettings struct {
	LockEnabled       bool // org.gnome.desktop.screensaver lock-enabled
	IdleDelaySeconds  int  // org.gnome.desktop.session idle-delay (0 = never)
	LockDelaySeconds  int  // org.gnome.desktop.screensaver lock-delay
	LockScreenBlocked bool // org.gnome.desktop.lockdown disable-lock-screen
}

// gnomeScreenLock turns GNOME settings into the protocol value. The screen
// blanks after idle-delay and, when locking is on, locks lock-delay seconds later.
func gnomeScreenLock(s gnomeSettings) protocol.ScreenLockValue {
	locks := s.LockEnabled && !s.LockScreenBlocked
	v := protocol.ScreenLockValue{
		Enabled:          locks && s.IdleDelaySeconds > 0,
		Mechanism:        ptr(protocol.MechanismIdleLock),
		PasswordRequired: ptr(locks),
		GraceSeconds:     ptr(s.LockDelaySeconds),
	}
	if s.IdleDelaySeconds > 0 {
		v.TimeoutSeconds = ptr(s.IdleDelaySeconds)
	}
	return v
}

// parseINI reads a KDE style INI file into group -> key -> value. Kiosk
// markers such as "[Daemon][$i]" are folded into their group.
func parseINI(data []byte) map[string]map[string]string {
	out := map[string]map[string]string{}
	group := ""
	s := bufio.NewScanner(bytes.NewReader(data))
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			end := strings.Index(line, "]")
			if end > 0 {
				group = line[1:end]
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if i := strings.Index(k, "[$"); i > 0 {
			k = k[:i]
		}
		if out[group] == nil {
			out[group] = map[string]string{}
		}
		out[group][k] = strings.TrimSpace(v)
	}
	return out
}

// kdeScreenLock applies KDE's kscreenlocker defaults (lock automatically
// after 5 minutes, 5 seconds grace), then the system file, then the user's file.
func kdeScreenLock(systemFile, userFile []byte) protocol.ScreenLockValue {
	autolock, timeoutMin, graceSec := true, 5, 5
	for _, f := range [][]byte{systemFile, userFile} {
		d := parseINI(f)["Daemon"]
		if v, ok := d["Autolock"]; ok {
			autolock = v == "true"
		}
		if v, ok := d["Timeout"]; ok {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				timeoutMin = n
			}
		}
		if v, ok := d["LockGrace"]; ok {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				graceSec = n
			}
		}
	}
	v := protocol.ScreenLockValue{
		Enabled:          autolock && timeoutMin > 0,
		Mechanism:        ptr(protocol.MechanismIdleLock),
		PasswordRequired: ptr(autolock),
		GraceSeconds:     ptr(graceSec),
	}
	if autolock && timeoutMin > 0 {
		v.TimeoutSeconds = ptr(timeoutMin * 60)
	}
	return v
}

// ---------- OS updates (apt) ----------

// parseAptConfig reads `apt-config dump` lines such as `APT::Periodic::Unattended-Upgrade "1";`.
func parseAptConfig(out []byte) map[string]string {
	cfg := map[string]string{}
	s := bufio.NewScanner(bytes.NewReader(out))
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		k, v, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		v = strings.TrimSuffix(strings.TrimSpace(v), ";")
		cfg[k] = strings.Trim(v, `"`)
	}
	return cfg
}

// aptPeriodicOn reports whether an APT::Periodic value enables the job.
func aptPeriodicOn(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no", "off", "never":
		return false
	}
	return true
}

// parseAptSimulation counts "Inst" lines of `apt-get -s dist-upgrade`, and
// those coming from a security archive.
func parseAptSimulation(out []byte) (total, security int) {
	s := bufio.NewScanner(bytes.NewReader(out))
	for s.Scan() {
		line := s.Text()
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		total++
		l := strings.ToLower(line)
		if strings.Contains(l, "-security") || strings.Contains(l, "debian-security") {
			security++
		}
	}
	return total, security
}

// lastDpkgUpgrade finds the newest "upgrade" entry in dpkg.log content.
// dpkg writes local time without a zone, so loc must be the system zone.
func lastDpkgUpgrade(data []byte, loc *time.Location) *time.Time {
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		f := strings.Fields(lines[i])
		if len(f) < 3 || f[2] != "upgrade" {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02 15:04:05", f[0]+" "+f[1], loc)
		if err != nil {
			continue
		}
		u := t.UTC()
		return &u
	}
	return nil
}

// ---------- endpoint protection ----------

// knownProduct is an antivirus or EDR product the agent recognises. Products
// are detected by install path or process name only: the agent never scans
// the file system and never sends process names.
type knownProduct struct {
	Name      string
	Vendor    string
	Kind      string
	Paths     []string // any existing path means installed
	Processes []string // process names; any running means running
	Realtime  []string // process names that mean on-access scanning is running
	Signature []string // files whose modification time is the signature date
}

var linuxProducts = []knownProduct{
	{Name: "ClamAV", Vendor: "Cisco", Kind: protocol.KindAV,
		Paths: []string{"/usr/sbin/clamd"}, Processes: []string{"clamd"}, Realtime: []string{"clamonacc"},
		Signature: []string{"/var/lib/clamav/daily.cld", "/var/lib/clamav/daily.cvd"}},
	{Name: "Microsoft Defender for Endpoint", Vendor: "Microsoft", Kind: protocol.KindBoth,
		Paths: []string{"/opt/microsoft/mdatp"}, Processes: []string{"wdavdaemon"}},
	{Name: "CrowdStrike Falcon", Vendor: "CrowdStrike", Kind: protocol.KindEDR,
		Paths: []string{"/opt/CrowdStrike"}, Processes: []string{"falcon-sensor", "falcond"}},
	{Name: "SentinelOne", Vendor: "SentinelOne", Kind: protocol.KindEDR,
		Paths: []string{"/opt/sentinelone"}, Processes: []string{"s1-agent", "sentinelone-age"}},
	{Name: "Sophos Protection for Linux", Vendor: "Sophos", Kind: protocol.KindBoth,
		Paths: []string{"/opt/sophos-spl"}, Processes: []string{"sophos_threat_d"}},
	{Name: "ESET Server Security", Vendor: "ESET", Kind: protocol.KindAV,
		Paths: []string{"/opt/eset"}, Processes: []string{"esets_daemon", "oaeventd"}},
}

// detectProducts matches known products against installed paths and running
// process names (lowercase). exists and modTime come from the Env.
func detectProducts(list []knownProduct, running map[string]bool, exists func(string) bool, modTime func(string) *time.Time, now time.Time) []protocol.ProtectionProduct {
	out := []protocol.ProtectionProduct{}
	anyOf := func(names []string) bool {
		for _, n := range names {
			if running[strings.ToLower(n)] {
				return true
			}
		}
		return false
	}
	for _, p := range list {
		installed := false
		for _, path := range p.Paths {
			if exists(path) {
				installed = true
				break
			}
		}
		isRunning := anyOf(p.Processes)
		if !installed && !isRunning {
			continue
		}
		prod := protocol.ProtectionProduct{
			Name: p.Name, Vendor: p.Vendor, Kind: p.Kind,
			Running: ptr(isRunning),
		}
		if len(p.Realtime) > 0 {
			prod.RealtimeProtection = ptr(anyOf(p.Realtime))
		}
		for _, f := range p.Signature {
			if t := modTime(f); t != nil {
				prod.SignatureAgeDays = ptr(daysSince(*t, now))
				break
			}
		}
		out = append(out, prod)
	}
	return out
}
