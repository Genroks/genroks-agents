package ui

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Genroks/genroks-agents/internal/protocol"
)

func ptr[T any](v T) *T { return &v }

func collected(check string, value any) protocol.Observation {
	return protocol.Observation{CheckID: check, CollectorVersion: "1", CollectedAt: time.Now(), Status: protocol.StatusCollected, Value: value}
}

func TestDescribeFacts(t *testing.T) {
	cases := []struct {
		obs  protocol.Observation
		want string
	}{
		{collected(protocol.CheckDiskEncryption, protocol.DiskEncryptionValue{Encrypted: true, Protection: "on", Method: "filevault"}), "Encrypted with FileVault"},
		{collected(protocol.CheckDiskEncryption, protocol.DiskEncryptionValue{Encrypted: true, Protection: "suspended", Method: "bitlocker"}), "Encrypted, protection suspended"},
		{collected(protocol.CheckDiskEncryption, protocol.DiskEncryptionValue{Encrypted: false, Protection: "off"}), "Not encrypted"},
		{collected(protocol.CheckScreenLock, protocol.ScreenLockValue{Enabled: true, TimeoutSeconds: ptr(300), GraceSeconds: ptr(5), PasswordRequired: ptr(true)}), "Locks after 5 min, password 5 s later"},
		{collected(protocol.CheckScreenLock, protocol.ScreenLockValue{Enabled: false}), "Does not lock by itself"},
		{collected(protocol.CheckFirewall, protocol.FirewallValue{Enabled: false, Provider: protocol.FirewallUFW}), "Off (ufw)"},
		{collected(protocol.CheckFirewall, protocol.FirewallValue{Enabled: false, Provider: protocol.FirewallWindows, Profiles: []protocol.FirewallProfile{{Name: "domain", Enabled: true}, {Name: "public", Enabled: false}}}), "Off for: public network"},
		{collected(protocol.CheckEndpointProtection, protocol.EndpointProtectionValue{Products: []protocol.ProtectionProduct{}}), "None found"},
		{collected(protocol.CheckEndpointProtection, protocol.EndpointProtectionValue{Products: []protocol.ProtectionProduct{{Name: "XProtect", Builtin: true}}}), "XProtect (built in)"},
		{collected(protocol.CheckOSUpdates, protocol.OSUpdatesValue{AutoUpdatesEnabled: ptr(true), PendingUpdates: ptr(159), PendingSecurityUpdates: ptr(3), RebootPending: ptr(false)}), "Automatic · 159 updates pending, 3 for security"},
		// A value decoded from JSON (a map) reads the same as a typed one.
		{collected(protocol.CheckFirewall, map[string]any{"enabled": true, "provider": "macos_application_firewall"}), "On (macOS)"},
		{protocol.Observation{CheckID: protocol.CheckScreenLock, Status: protocol.StatusUnavailable, Reason: protocol.ReasonNoUserSession}, "Not read: nobody was signed in"},
		{protocol.Observation{CheckID: protocol.CheckFirewall, Status: protocol.StatusPermissionDenied}, "Not read: needs administrator rights"},
	}
	for _, c := range cases {
		if got, _ := Describe(c.obs); got != c.want {
			t.Errorf("Describe(%s) = %q, want %q", c.obs.CheckID, got, c.want)
		}
	}
}

func TestDuration(t *testing.T) {
	for seconds, want := range map[int]string{45: "45 s", 300: "5 min", 900: "15 min", 5400: "1 h 30 min", 7200: "2 h"} {
		if got := Duration(seconds); got != want {
			t.Errorf("Duration(%d) = %q, want %q", seconds, got, want)
		}
	}
}

func TestPlainOutputHasNoEscapes(t *testing.T) {
	var buf bytes.Buffer
	p := New(&buf) // a buffer is not a terminal
	p.Banner("1.2.3", "Read-only security checks")
	finish := p.Start("Running the first check")
	finish("ok", "First check sent", "5 settings read")
	p.Report(protocol.Report{Observations: []protocol.Observation{collected(protocol.CheckFirewall, protocol.FirewallValue{Enabled: true, Provider: protocol.FirewallUFW})}})
	out := buf.String()
	if strings.Contains(out, "\x1b") {
		t.Fatalf("plain output contains escape sequences: %q", out)
	}
	for _, want := range []string{"Genroks Agent  1.2.3", "+ First check sent", "Firewall", "On (ufw)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output misses %q:\n%s", want, out)
		}
	}
}
