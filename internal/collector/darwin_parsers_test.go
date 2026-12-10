package collector

import (
	"testing"
	"time"

	"github.com/Genroks/genroks-agents/internal/plist"
	"github.com/Genroks/genroks-agents/internal/protocol"
)

func TestFdesetupStatus(t *testing.T) {
	cases := map[string]struct {
		enc  bool
		prot string
	}{
		"FileVault is On.\n":  {true, "on"},
		"FileVault is Off.\n": {false, "off"},
		"FileVault is Off.\nDeferred enablement appears to be active for user 'someone'.\n": {false, "off"},
		"FileVault is On.\nEncryption in progress: Percent completed = 42\n":                {false, "partial"},
		"FileVault is On.\nDecryption in progress: Percent completed = 7\n":                 {false, "partial"},
	}
	for out, want := range cases {
		v := diskValue(t, parseFdesetupStatus([]byte(out)))
		if v.Encrypted != want.enc || v.Protection != want.prot {
			t.Errorf("%q: got %+v", out, v)
		}
	}
	if r := parseFdesetupStatus([]byte("something else")); r.Status != protocol.StatusError {
		t.Fatal("unknown output must be a parse error")
	}
}

func TestFirewallGlobalState(t *testing.T) {
	for out, want := range map[string]bool{
		"Firewall is enabled. (State = 1)\n":                                         true,
		"Firewall is disabled. (State = 0)\n":                                        false,
		"Firewall is blocking all non-essential incoming connections. (State = 2)\n": true,
		"Firewall is enabled.\n":                                                     true,
	} {
		got, ok := parseFirewallGlobalState([]byte(out))
		if !ok || got != want {
			t.Errorf("%q: got %v %v", out, got, ok)
		}
	}
	if _, ok := parseFirewallGlobalState([]byte("")); ok {
		t.Fatal("empty output must not parse")
	}
}

func TestScreenLockStatus(t *testing.T) {
	cases := []struct {
		out      string
		required bool
		grace    int
	}{
		{"2026-12-10 09:12:01.123 sysadminctl[812:1234] screenLock delay is immediate\n", true, 0},
		{"2026-12-10 09:12:01.123 sysadminctl[812:1234] screenLock delay is 300 seconds\n", true, 300},
		{"2026-12-10 09:12:01.123 sysadminctl[812:1234] screenLock delay is 1 second\n", true, 1},
		{"2026-12-10 09:12:01.123 sysadminctl[812:1234] screenLock is off\n", false, 0},
	}
	for _, c := range cases {
		req, grace, ok := parseScreenLockStatus([]byte(c.out))
		if !ok || req != c.required || grace != c.grace {
			t.Errorf("%q: got %v %d %v", c.out, req, grace, ok)
		}
	}
	if _, _, ok := parseScreenLockStatus([]byte("sysadminctl: unknown option")); ok {
		t.Fatal("unknown output must not parse")
	}
}

func TestMacScreenLockValue(t *testing.T) {
	if n, ok := parsePmsetDisplaySleep([]byte("System-wide power settings:\nCurrently in use:\n standby              1\n displaysleep         10 (display sleep prevented by coreaudiod)\n sleep                1\n")); !ok || n != 10 {
		t.Fatalf("displaysleep = %d %v", n, ok)
	}
	idle := 1200
	sleep := 10
	v := macScreenLockValue(macScreenLock{PasswordRequired: true, GraceSeconds: 5, ScreenSaverIdle: &idle, DisplaySleepMin: &sleep})
	if !v.Enabled || *v.TimeoutSeconds != 600 || *v.GraceSeconds != 5 {
		t.Fatalf("display sleep at 10 min comes first: %+v", v)
	}
	zero := 0
	never := macScreenLockValue(macScreenLock{PasswordRequired: true, ScreenSaverIdle: &zero, DisplaySleepMin: &zero})
	if never.Enabled || never.TimeoutSeconds != nil {
		t.Fatalf("never sleeping never locks: %+v", never)
	}
	off := macScreenLockValue(macScreenLock{PasswordRequired: false, DisplaySleepMin: &sleep})
	if off.Enabled || *off.PasswordRequired || off.GraceSeconds != nil {
		t.Fatalf("no password: %+v", off)
	}
}

func TestMacUpdatesValue(t *testing.T) {
	local, err := plist.Parse([]byte(`<plist><dict>
	  <key>AutomaticallyInstallMacOSUpdates</key><true/>
	  <key>LastRecommendedUpdatesAvailable</key><integer>1</integer>
	  <key>LastSuccessfulDate</key><date>2026-12-09T07:41:02Z</date>
	</dict></plist>`))
	if err != nil {
		t.Fatal(err)
	}
	hist, err := plist.ParseValue([]byte(`<plist><array>
	  <dict><key>date</key><date>2026-11-01T10:00:00Z</date><key>processName</key><string>softwareupdated</string></dict>
	  <dict><key>date</key><date>2026-12-01T10:00:00Z</date><key>processName</key><string>Installer</string></dict>
	  <dict><key>date</key><date>2026-11-20T10:00:00Z</date><key>processName</key><string>softwareupdated</string></dict>
	</array></plist>`))
	if err != nil {
		t.Fatal(err)
	}
	v := macUpdatesValue(local, nil, hist.([]any))
	if !*v.AutoUpdatesEnabled || *v.PendingUpdates != 1 || v.LastUpdateCheckAt == nil {
		t.Fatalf("got %+v", v)
	}
	if !v.LastUpdateInstalledAt.Equal(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("installer entries are not OS updates: %v", v.LastUpdateInstalledAt)
	}
	managed, _ := plist.Parse([]byte(`<plist><dict><key>AutomaticDownload</key><false/></dict></plist>`))
	if v := macUpdatesValue(local, managed, nil); *v.AutoUpdatesEnabled {
		t.Fatal("a managed profile wins over local settings")
	}
	if v := macUpdatesValue(nil, nil, nil); *v.AutoUpdatesEnabled {
		t.Fatal("by default macOS does not install OS updates automatically")
	}
}

func TestProcessNamesAndXProtect(t *testing.T) {
	names := processNames([]byte("/usr/libexec/logd\n/Library/CS/falcond\n  /Applications/Malwarebytes.app/Contents/Library/RTProtectionDaemon\n"))
	if !names["falcond"] || !names["rtprotectiondaemon"] {
		t.Fatalf("names = %v", names)
	}
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	updated := now.Add(-72 * time.Hour)
	p := xprotectProduct(&updated, now)
	if !p.Builtin || p.Running != nil || *p.SignatureAgeDays != 3 {
		t.Fatalf("got %+v", p)
	}
}
