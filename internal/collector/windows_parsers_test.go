package collector

import (
	"testing"
	"time"

	"github.com/Genroks/genroks-agents/internal/protocol"
)

func TestBitLocker(t *testing.T) {
	cases := []struct {
		name, json, protection string
		encrypted              bool
	}{
		{"on", `{"ok":true,"sys":"C:","volumes":[{"DriveLetter":"C:","VolumeType":0,"ProtectionStatus":1,"ConversionStatus":1}]}`, "on", true},
		{"suspended", `{"ok":true,"sys":"C:","volumes":[{"DriveLetter":"C:","VolumeType":0,"ProtectionStatus":0,"ConversionStatus":1}]}`, "suspended", true},
		{"off", `{"ok":true,"sys":"C:","volumes":[{"DriveLetter":"C:","VolumeType":0,"ProtectionStatus":0,"ConversionStatus":0}]}`, "off", false},
		{"encrypting", `{"ok":true,"sys":"C:","volumes":[{"DriveLetter":"C:","VolumeType":0,"ProtectionStatus":0,"ConversionStatus":2}]}`, "partial", false},
		{"data drive plain", `{"ok":true,"sys":"C:","volumes":[{"DriveLetter":"C:","VolumeType":0,"ProtectionStatus":1,"ConversionStatus":1},{"DriveLetter":"D:","VolumeType":1,"ProtectionStatus":0,"ConversionStatus":0}]}`, "partial", true},
		{"recovery partition ignored", `{"ok":true,"sys":"C:","volumes":[{"DriveLetter":"C:","VolumeType":0,"ProtectionStatus":1,"ConversionStatus":1},{"DriveLetter":null,"VolumeType":1,"ProtectionStatus":0,"ConversionStatus":0}]}`, "on", true},
		{"usb stick ignored", `{"ok":true,"sys":"C:","volumes":[{"DriveLetter":"C:","VolumeType":0,"ProtectionStatus":1,"ConversionStatus":1},{"DriveLetter":"E:","VolumeType":2,"ProtectionStatus":0,"ConversionStatus":0}]}`, "on", true},
		{"no VolumeType, matched by drive", `{"ok":true,"sys":"c:","volumes":[{"DriveLetter":"C:","ProtectionStatus":1,"ConversionStatus":1}]}`, "on", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := diskValue(t, parseBitLocker([]byte(c.json)))
			if v.Protection != c.protection || v.Encrypted != c.encrypted {
				t.Fatalf("got %+v", v)
			}
		})
	}
	if r := parseBitLocker([]byte(`{"ok":false,"category":"PermissionDenied"}`)); r.Status != protocol.StatusPermissionDenied {
		t.Fatalf("got %+v", r)
	}
	if r := parseBitLocker([]byte(`{"ok":false,"category":"MetadataError"}`)); r.Status != protocol.StatusUnsupported {
		t.Fatalf("missing BitLocker namespace: %+v", r)
	}
	if r := parseBitLocker([]byte(`{"ok":true,"sys":"C:","volumes":[]}`)); r.Status != protocol.StatusUnsupported {
		t.Fatalf("no system volume: %+v", r)
	}
}

func TestWindowsFirewall(t *testing.T) {
	r := parseWindowsFirewall([]byte(`{"ok":true,"domain":true,"private":true,"public":false}`))
	v := r.Value.(protocol.FirewallValue)
	if v.Enabled || len(v.Profiles) != 3 || v.Profiles[2].Enabled {
		t.Fatalf("one profile off means not enabled: %+v", v)
	}
	r = parseWindowsFirewall([]byte(`{"ok":true,"domain":true,"private":true,"public":true}`))
	if !r.Value.(protocol.FirewallValue).Enabled {
		t.Fatal("all profiles on")
	}
	if r := parseWindowsFirewall([]byte(`{"ok":true}`)); r.Status != protocol.StatusError {
		t.Fatalf("missing profiles must not count: %+v", r)
	}
}

func TestDecodeProductState(t *testing.T) {
	for state, want := range map[int64][2]bool{
		0x061100: {true, true},  // enabled, definitions current (397568)
		0x060100: {false, true}, // disabled
		0x061110: {true, false}, // enabled, definitions out of date
		0x041000: {true, true},  // third-party product enabled
		0x051000: {true, true},
	} {
		on, current := decodeProductState(state)
		if on != want[0] || current != want[1] {
			t.Errorf("%#x: got %v %v", state, on, current)
		}
	}
}

func TestWindowsProtection(t *testing.T) {
	data := []byte(`{"sc":[{"displayName":"Windows Defender","productState":397568}],"defender":{"am":true,"rtp":true,"age":1,"mode":"Normal"}}`)
	r := parseWindowsProtection(data, map[string]serviceState{"Sense": {Installed: true, Running: true}})
	v := r.Value.(protocol.EndpointProtectionValue)
	if len(v.Products) != 2 {
		t.Fatalf("got %+v", v.Products)
	}
	d := v.Products[0]
	if d.Name != defenderName || !d.Builtin || !*d.RealtimeProtection || *d.SignatureAgeDays != 1 || !*d.SignaturesUpToDate {
		t.Fatalf("defender: %+v", d)
	}
	if v.Products[1].Name != "Microsoft Defender for Endpoint" || v.Products[1].Kind != protocol.KindEDR {
		t.Fatalf("EDR: %+v", v.Products[1])
	}

	// A third-party AV puts Defender into passive mode.
	data = []byte(`{"sc":[{"displayName":"CrowdStrike Falcon Sensor","productState":266240},{"displayName":"Windows Defender","productState":393472}],"defender":{"am":true,"rtp":true,"age":0,"mode":"Passive Mode"}}`)
	r = parseWindowsProtection(data, map[string]serviceState{"CSFalconService": {Installed: true, Running: true}})
	v = r.Value.(protocol.EndpointProtectionValue)
	if len(v.Products) != 2 || v.Products[0].Kind != protocol.KindBoth || *v.Products[1].RealtimeProtection {
		t.Fatalf("got %+v", v.Products)
	}

	// Windows Server has no Security Center.
	data = []byte(`{"scError":"MetadataError","defender":{"am":true,"rtp":false,"age":3,"mode":"Normal"}}`)
	v = parseWindowsProtection(data, nil).Value.(protocol.EndpointProtectionValue)
	if len(v.Products) != 1 || *v.Products[0].RealtimeProtection {
		t.Fatalf("server: %+v", v.Products)
	}

	if r := parseWindowsProtection([]byte(`{"scError":"PermissionDenied","defenderError":"PermissionDenied"}`), nil); r.Status != protocol.StatusPermissionDenied {
		t.Fatalf("got %+v", r)
	}
}

func TestWindowsUpdates(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	dates := []byte(`{"ok":true,"search":"2026-12-10T06:00:00Z","install":"1899-12-30T00:00:00Z"}`)
	v := windowsUpdatesValue(winUpdateInputs{UpdateDates: dates}, now)
	if !*v.AutoUpdatesEnabled || *v.RebootPending || v.LastUpdateCheckAt == nil || v.LastUpdateInstalledAt != nil {
		t.Fatalf("defaults: %+v", v)
	}
	one, two := uint64(1), uint64(2)
	if v := windowsUpdatesValue(winUpdateInputs{NoAutoUpdate: &one}, now); *v.AutoUpdatesEnabled {
		t.Fatal("NoAutoUpdate=1")
	}
	if v := windowsUpdatesValue(winUpdateInputs{AUOptions: &two}, now); *v.AutoUpdatesEnabled {
		t.Fatal("notify only is not automatic")
	}
	paused := now.Add(72 * time.Hour)
	if v := windowsUpdatesValue(winUpdateInputs{PausedUntil: &paused}, now); *v.AutoUpdatesEnabled {
		t.Fatal("paused")
	}
	if v := windowsUpdatesValue(winUpdateInputs{ServiceDisabled: true}, now); *v.AutoUpdatesEnabled {
		t.Fatal("service disabled")
	}
	if p := parsePauseDate("2026-12-13T10:00:00Z"); p == nil || p.Day() != 13 {
		t.Fatal("pause date")
	}
}

func TestWindowsScreenLock(t *testing.T) {
	v, ok := windowsScreenLock(winScreenLockInputs{HasUser: true, SaverActive: "1", SaverSecure: "1", SaverTimeout: "600", SaverExe: `C:\Windows\system32\scrnsave.scr`, GracePeriod: "5"})
	if !ok || !v.Enabled || *v.Mechanism != protocol.MechanismScreensaver || *v.TimeoutSeconds != 600 || *v.GraceSeconds != 5 {
		t.Fatalf("screen saver: %+v", v)
	}
	limit := uint64(300)
	v, ok = windowsScreenLock(winScreenLockInputs{InactivityTimeoutSecs: &limit, HasUser: true, SaverActive: "1", SaverSecure: "1", SaverTimeout: "900", SaverExe: "x.scr"})
	if !ok || *v.Mechanism != protocol.MechanismInactivityPolicy || *v.TimeoutSeconds != 300 {
		t.Fatalf("the shorter mechanism wins: %+v", v)
	}
	v, ok = windowsScreenLock(winScreenLockInputs{HasUser: true, SaverActive: "1", SaverSecure: "0", SaverTimeout: "600", SaverExe: "x.scr"})
	if !ok || v.Enabled || *v.PasswordRequired {
		t.Fatalf("saver without password: %+v", v)
	}
	v, ok = windowsScreenLock(winScreenLockInputs{HasUser: true, SaverActive: "1", SaverSecure: "1", SaverTimeout: "600"})
	if !ok || v.Enabled {
		t.Fatalf("no screen saver selected: %+v", v)
	}
	if _, ok := windowsScreenLock(winScreenLockInputs{}); ok {
		t.Fatal("no user and no machine policy is unavailable, not off")
	}
	if v, ok := windowsScreenLock(winScreenLockInputs{InactivityTimeoutSecs: &limit}); !ok || !v.Enabled {
		t.Fatal("machine policy applies without a user")
	}
}
