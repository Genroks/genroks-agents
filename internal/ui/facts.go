package ui

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Genroks/genroks-agents/internal/protocol"
)

// Labels of the checks, in report order.
var checkLabels = map[string]string{
	protocol.CheckDiskEncryption:     "Disk encryption",
	protocol.CheckScreenLock:         "Screen lock",
	protocol.CheckFirewall:           "Firewall",
	protocol.CheckEndpointProtection: "Malware protection",
	protocol.CheckOSUpdates:          "Automatic updates",
}

// CheckLabel returns the readable name of a check.
func CheckLabel(checkID string) string {
	if l, ok := checkLabels[checkID]; ok {
		return l
	}
	return checkID
}

var unreadable = map[string]string{
	string(protocol.ReasonNoUserSession):    "nobody was signed in",
	string(protocol.StatusPermissionDenied): "needs administrator rights",
	string(protocol.StatusUnsupported):      "not supported on this system",
	string(protocol.StatusNotApplicable):    "does not apply",
	string(protocol.StatusUnavailable):      "not available right now",
	string(protocol.StatusTimeout):          "took too long",
	string(protocol.StatusError):            "could not be read",
	string(protocol.ReasonToolMissing):      "a system tool is missing",
	string(protocol.ReasonCommandFailed):    "could not be read",
	string(protocol.ReasonParseFailed):      "could not be read",
}

// Describe says in a few words what the agent observed for one check. Facts only: whether a fact
// is good enough is decided by Genroks, not here. The second result is false when the fact could
// not be read.
func Describe(o protocol.Observation) (string, bool) {
	if o.Status != protocol.StatusCollected || o.Value == nil {
		key := string(o.Status)
		if o.Status == protocol.StatusUnavailable && o.Reason != "" {
			key = string(o.Reason)
		}
		why, ok := unreadable[key]
		if !ok {
			why = "could not be read"
		}
		return "Not read: " + why, false
	}
	switch o.CheckID {
	case protocol.CheckDiskEncryption:
		var v protocol.DiskEncryptionValue
		if decode(o.Value, &v) {
			return describeDisk(v), true
		}
	case protocol.CheckScreenLock:
		var v protocol.ScreenLockValue
		if decode(o.Value, &v) {
			return describeScreenLock(v), true
		}
	case protocol.CheckFirewall:
		var v protocol.FirewallValue
		if decode(o.Value, &v) {
			return describeFirewall(v), true
		}
	case protocol.CheckEndpointProtection:
		var v protocol.EndpointProtectionValue
		if decode(o.Value, &v) {
			return describeProtection(v), true
		}
	case protocol.CheckOSUpdates:
		var v protocol.OSUpdatesValue
		if decode(o.Value, &v) {
			return describeUpdates(v), true
		}
	}
	return "Read", true
}

// decode converts a typed value or a decoded JSON map into the typed struct.
func decode(value any, into any) bool {
	data, err := json.Marshal(value)
	return err == nil && json.Unmarshal(data, into) == nil
}

var methods = map[string]string{"bitlocker": "BitLocker", "filevault": "FileVault", "luks": "LUKS", "dm-crypt": "dm-crypt"}

func describeDisk(v protocol.DiskEncryptionValue) string {
	switch {
	case v.Protection == "suspended":
		return "Encrypted, protection suspended"
	case v.Protection == "partial":
		return "Only partly encrypted"
	case v.Protection == "unknown" && v.Encrypted:
		return "Encrypted, protection status unknown"
	case !v.Encrypted || v.Protection == "off":
		return "Not encrypted"
	case methods[v.Method] != "":
		return "Encrypted with " + methods[v.Method]
	default:
		return "Encrypted"
	}
}

// Duration formats seconds as "45 s", "15 min", "1 h 30 min".
func Duration(seconds int) string {
	if seconds < 60 {
		return fmt.Sprintf("%d s", seconds)
	}
	minutes := (seconds + 30) / 60
	if minutes < 60 {
		return fmt.Sprintf("%d min", minutes)
	}
	if minutes%60 == 0 {
		return fmt.Sprintf("%d h", minutes/60)
	}
	return fmt.Sprintf("%d h %d min", minutes/60, minutes%60)
}

func describeScreenLock(v protocol.ScreenLockValue) string {
	if !v.Enabled {
		return "Does not lock by itself"
	}
	if v.TimeoutSeconds == nil {
		return "Locks, delay unknown"
	}
	text := "Locks after " + Duration(*v.TimeoutSeconds)
	switch {
	case v.PasswordRequired != nil && !*v.PasswordRequired:
		text += ", no password needed"
	case v.GraceSeconds != nil && *v.GraceSeconds > 0:
		text += ", password " + Duration(*v.GraceSeconds) + " later"
	}
	return text
}

var firewalls = map[string]string{
	protocol.FirewallWindows: "Windows Defender Firewall",
	protocol.FirewallMacOS:   "macOS",
	protocol.FirewallUFW:     "ufw",
	protocol.FirewallD:       "firewalld",
	protocol.FirewallNFT:     "nftables",
	protocol.FirewallIPT:     "iptables",
}

func describeFirewall(v protocol.FirewallValue) string {
	if v.Provider == protocol.FirewallNone {
		return "No firewall found"
	}
	name := firewalls[v.Provider]
	if name == "" {
		name = v.Provider
	}
	if v.Enabled {
		return "On (" + name + ")"
	}
	var off []string
	for _, p := range v.Profiles {
		if !p.Enabled {
			off = append(off, p.Name+" network")
		}
	}
	if len(off) > 0 && len(off) < len(v.Profiles) {
		return "Off for: " + strings.Join(off, ", ")
	}
	return "Off (" + name + ")"
}

func describeProtection(v protocol.EndpointProtectionValue) string {
	if len(v.Products) == 0 {
		return "None found"
	}
	var parts []string
	for _, p := range v.Products {
		var notes []string
		if p.Builtin {
			notes = append(notes, "built in")
		}
		switch {
		case p.Running != nil && !*p.Running:
			notes = append(notes, "not running")
		case p.RealtimeProtection != nil && !*p.RealtimeProtection:
			notes = append(notes, "real-time protection off")
		}
		if p.SignatureAgeDays != nil && *p.SignatureAgeDays > 1 {
			notes = append(notes, fmt.Sprintf("signatures %d days old", *p.SignatureAgeDays))
		}
		if len(notes) > 0 {
			parts = append(parts, p.Name+" ("+strings.Join(notes, ", ")+")")
		} else {
			parts = append(parts, p.Name)
		}
	}
	return strings.Join(parts, ", ")
}

func describeUpdates(v protocol.OSUpdatesValue) string {
	parts := []string{"Unknown whether automatic"}
	if v.AutoUpdatesEnabled != nil {
		parts[0] = "Not automatic"
		if *v.AutoUpdatesEnabled {
			parts[0] = "Automatic"
		}
	}
	if v.PendingUpdates != nil && *v.PendingUpdates > 0 {
		pending := fmt.Sprintf("%d updates pending", *v.PendingUpdates)
		if *v.PendingUpdates == 1 {
			pending = "1 update pending"
		}
		if v.PendingSecurityUpdates != nil && *v.PendingSecurityUpdates > 0 {
			pending += fmt.Sprintf(", %d for security", *v.PendingSecurityUpdates)
		}
		parts = append(parts, pending)
	}
	if v.RebootPending != nil && *v.RebootPending {
		parts = append(parts, "restart pending")
	}
	return strings.Join(parts, " · ")
}

// Report prints what a scan observed, one line per check.
func (p *Printer) Report(r protocol.Report) {
	for _, o := range r.Observations {
		text, read := Describe(o)
		if !read {
			text = p.paint(dim, text)
		}
		p.printf("    %s%s\n", pad(CheckLabel(o.CheckID), 22), text)
	}
}
