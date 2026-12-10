package collector

// Parsers and rules for Windows. No build tags: they are tested on every OS.
//
// Windows facts come from CIM and COM through short, fixed PowerShell
// scripts that print JSON (property names and numbers are never translated),
// and from the registry and the service manager in Go. Localized command
// output such as manage-bde or netsh is never parsed.

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/Genroks/genroks-agents/internal/protocol"
)

// psFailure is the shape every script prints when its query fails.
type psFailure struct {
	OK       *bool  `json:"ok"`
	Category string `json:"category"`
}

// psFailureResult maps a PowerShell error category to a status.
func psFailureResult(category string) Result {
	switch category {
	case "PermissionDenied":
		return Denied()
	case "MetadataError", "ObjectNotFound", "InvalidArgument", "NotImplemented":
		// The CIM namespace or class does not exist on this Windows edition.
		return Unsupported(protocol.ReasonConfiguration)
	}
	return Failed(protocol.ReasonCommandFailed)
}

// ---------- BitLocker ----------

type bitlockerVolume struct {
	DriveLetter      *string `json:"DriveLetter"`
	VolumeType       *int    `json:"VolumeType"`
	ProtectionStatus *int    `json:"ProtectionStatus"`
	ConversionStatus *int    `json:"ConversionStatus"`
}

// parseBitLocker interprets Win32_EncryptableVolume: ConversionStatus
// (0 decrypted, 1 encrypted, 2 encrypting, 3 decrypting, 4 encryption
// paused, 5 decryption paused) and ProtectionStatus (0 off, 1 on, 2 unknown).
// VolumeType 0 is the OS volume, 1 a fixed data volume, 2 removable.
func parseBitLocker(data []byte) Result {
	var doc struct {
		psFailure
		SystemDrive string            `json:"sys"`
		Volumes     []bitlockerVolume `json:"volumes"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return Failed(protocol.ReasonParseFailed)
	}
	if doc.OK == nil || !*doc.OK {
		return psFailureResult(doc.Category)
	}

	var sys *bitlockerVolume
	var volumes []protocol.Volume
	allData := true
	for i := range doc.Volumes {
		v := &doc.Volumes[i]
		if v.VolumeType != nil && *v.VolumeType == 2 {
			continue // removable drives are out of scope
		}
		isSys := (v.VolumeType != nil && *v.VolumeType == 0) ||
			(v.DriveLetter != nil && strings.EqualFold(*v.DriveLetter, doc.SystemDrive))
		encrypted := v.ConversionStatus != nil && *v.ConversionStatus == 1
		hasLetter := v.DriveLetter != nil && *v.DriveLetter != ""
		if hasLetter && len(volumes) < 16 {
			volumes = append(volumes, protocol.Volume{Mount: strings.ToUpper(*v.DriveLetter), Encrypted: encrypted})
		}
		if isSys && sys == nil {
			sys = v
		} else if hasLetter && !encrypted {
			// Hidden volumes without a drive letter (recovery, EFI) are never encrypted and do not count.
			allData = false
		}
	}
	if sys == nil {
		return Unsupported(protocol.ReasonConfiguration)
	}

	conv, prot := -1, -1
	if sys.ConversionStatus != nil {
		conv = *sys.ConversionStatus
	}
	if sys.ProtectionStatus != nil {
		prot = *sys.ProtectionStatus
	}
	value := protocol.DiskEncryptionValue{Encrypted: conv == 1, Volumes: volumes}
	switch {
	case conv == 1 && prot == 1:
		value.Protection = "on"
		if !allData {
			value.Protection = "partial"
		}
	case conv == 1 && prot == 0:
		value.Protection = "suspended" // encrypted, but the key is stored in the clear
	case conv >= 2 && conv <= 5:
		value.Protection = "partial"
	case conv == 0:
		value.Protection = "off"
	default:
		value.Protection = "unknown"
	}
	if conv >= 1 {
		value.Method = "bitlocker"
	}
	return Collected(value)
}

// ---------- firewall ----------

// parseWindowsFirewall reads the effective state of the three Windows
// Defender Firewall profiles (HNetCfg.FwPolicy2, which includes Group Policy).
func parseWindowsFirewall(data []byte) Result {
	var doc struct {
		psFailure
		Domain  *bool `json:"domain"`
		Private *bool `json:"private"`
		Public  *bool `json:"public"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return Failed(protocol.ReasonParseFailed)
	}
	if doc.OK == nil || !*doc.OK {
		return psFailureResult(doc.Category)
	}
	if doc.Domain == nil || doc.Private == nil || doc.Public == nil {
		return Failed(protocol.ReasonParseFailed)
	}
	return Collected(protocol.FirewallValue{
		Enabled:  *doc.Domain && *doc.Private && *doc.Public,
		Provider: protocol.FirewallWindows,
		Profiles: []protocol.FirewallProfile{
			{Name: "domain", Enabled: *doc.Domain},
			{Name: "private", Enabled: *doc.Private},
			{Name: "public", Enabled: *doc.Public},
		},
	})
}

// ---------- endpoint protection ----------

// decodeProductState reads the Security Center productState bit field. It is
// not formally documented, but has been stable for years: the middle byte
// says whether real-time scanning is on (0x10), the low byte whether the
// definitions are out of date (0x10).
func decodeProductState(state int64) (enabled, upToDate bool) {
	scanner := (state >> 8) & 0xFF
	defs := state & 0xFF
	return scanner&0x10 != 0, defs&0x10 == 0
}

// edrService is an EDR product found through its Windows service.
type edrService struct {
	Service string
	Name    string
	Vendor  string
}

var windowsEDRServices = []edrService{
	{Service: "Sense", Name: "Microsoft Defender for Endpoint", Vendor: "Microsoft"},
	{Service: "CSFalconService", Name: "CrowdStrike Falcon", Vendor: "CrowdStrike"},
	{Service: "SentinelAgent", Name: "SentinelOne", Vendor: "SentinelOne"},
}

// serviceState is the result of looking a service up in the service manager.
type serviceState struct {
	Installed bool
	Running   bool
}

const defenderName = "Microsoft Defender Antivirus"

// parseWindowsProtection merges Security Center products, Microsoft
// Defender's own status and EDR services into one product list.
func parseWindowsProtection(data []byte, services map[string]serviceState) Result {
	var doc struct {
		SecurityCenter []struct {
			DisplayName  string `json:"displayName"`
			ProductState *int64 `json:"productState"`
		} `json:"sc"`
		SecurityCenterError string `json:"scError"`
		Defender            *struct {
			Service  *bool  `json:"am"`
			Realtime *bool  `json:"rtp"`
			Age      *int   `json:"age"`
			Mode     string `json:"mode"`
		} `json:"defender"`
		DefenderError string `json:"defenderError"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return Failed(protocol.ReasonParseFailed)
	}
	if doc.SecurityCenterError == "PermissionDenied" && doc.DefenderError == "PermissionDenied" {
		return Denied()
	}

	products := []protocol.ProtectionProduct{}
	defenderIdx := -1
	for _, p := range doc.SecurityCenter {
		name := strings.TrimSpace(p.DisplayName)
		if name == "" {
			continue
		}
		prod := protocol.ProtectionProduct{Name: name, Kind: protocol.KindAV}
		if strings.Contains(strings.ToLower(name), "defender") {
			prod.Name, prod.Vendor, prod.Builtin = defenderName, "Microsoft", true
			defenderIdx = len(products)
		}
		if p.ProductState != nil {
			on, current := decodeProductState(*p.ProductState)
			prod.Running, prod.RealtimeProtection, prod.SignaturesUpToDate = ptr(on), ptr(on), ptr(current)
		}
		products = append(products, prod)
	}

	if d := doc.Defender; d != nil {
		if defenderIdx < 0 {
			products = append(products, protocol.ProtectionProduct{Name: defenderName, Vendor: "Microsoft", Kind: protocol.KindAV, Builtin: true})
			defenderIdx = len(products) - 1
		}
		prod := &products[defenderIdx]
		if d.Service != nil {
			prod.Running = ptr(*d.Service)
		}
		if d.Realtime != nil {
			prod.RealtimeProtection = ptr(*d.Realtime)
		}
		// In passive mode another product protects the device and Defender does not block.
		if strings.Contains(strings.ToLower(d.Mode), "passive") {
			prod.RealtimeProtection = ptr(false)
		}
		if d.Age != nil && *d.Age >= 0 && *d.Age < 3650 {
			prod.SignatureAgeDays = ptr(*d.Age)
		}
	}

	for _, e := range windowsEDRServices {
		st, ok := services[e.Service]
		if !ok || !st.Installed {
			continue
		}
		merged := false
		for i := range products {
			if strings.Contains(strings.ToLower(products[i].Name), strings.ToLower(e.Vendor)) && !products[i].Builtin {
				products[i].Kind = protocol.KindBoth
				products[i].Vendor = e.Vendor
				merged = true
			}
		}
		if !merged {
			products = append(products, protocol.ProtectionProduct{
				Name: e.Name, Vendor: e.Vendor, Kind: protocol.KindEDR, Running: ptr(st.Running),
			})
		}
	}
	if len(products) > 16 {
		products = products[:16]
	}
	return Collected(protocol.EndpointProtectionValue{Products: products})
}

// ---------- OS updates ----------

// winUpdateInputs are the registry, service and COM facts about updates.
type winUpdateInputs struct {
	NoAutoUpdate    *uint64    // policy: 1 disables automatic updates
	AUOptions       *uint64    // policy: 2 notify, 3 download only, 4 install, 5 local choice, 7 notify install
	ServiceDisabled bool       // the Windows Update service is disabled
	PausedUntil     *time.Time // a user or admin paused updates
	RebootRequired  bool
	UpdateDates     []byte // JSON from the update script
}

// windowsUpdatesValue decides automatic updates the same way Windows does:
// on by default, off when policy disables it or only notifies, when the
// service is disabled, or while updates are paused.
func windowsUpdatesValue(in winUpdateInputs, now time.Time) protocol.OSUpdatesValue {
	auto := true
	if in.NoAutoUpdate != nil && *in.NoAutoUpdate == 1 {
		auto = false
	}
	if in.AUOptions != nil {
		switch *in.AUOptions {
		case 1, 2, 3, 7:
			auto = false
		}
	}
	if in.ServiceDisabled || (in.PausedUntil != nil && in.PausedUntil.After(now)) {
		auto = false
	}
	v := protocol.OSUpdatesValue{AutoUpdatesEnabled: ptr(auto), RebootPending: ptr(in.RebootRequired)}

	var dates struct {
		OK      bool   `json:"ok"`
		Search  string `json:"search"`
		Install string `json:"install"`
	}
	if json.Unmarshal(in.UpdateDates, &dates) == nil && dates.OK {
		v.LastUpdateCheckAt = parseWUADate(dates.Search)
		v.LastUpdateInstalledAt = parseWUADate(dates.Install)
	}
	return v
}

// parseWUADate parses a Windows Update Agent date. The agent returns UTC
// and uses an early placeholder year when something never happened.
func parseWUADate(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil || t.Year() < 2000 {
		return nil
	}
	return &t
}

// parsePauseDate parses PauseUpdatesExpiryTime, an ISO 8601 string.
func parsePauseDate(s string) *time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return &t
		}
	}
	return nil
}

// ---------- screen lock ----------

// winScreenLockInputs are registry values that decide whether Windows locks
// an idle session. Policy screen saver values already win over user values.
type winScreenLockInputs struct {
	InactivityTimeoutSecs *uint64 // machine policy "Interactive logon: Machine inactivity limit"
	HasUser               bool
	SaverActive           string // "1" when a screen saver is enabled
	SaverSecure           string // "1" when it asks for the password
	SaverTimeout          string // seconds
	SaverExe              string // the screen saver program; empty means "(None)"
	GracePeriod           string // seconds before the password is required
}

// windowsScreenLock returns the value, or ok=false when nobody is signed in
// and no machine policy applies.
func windowsScreenLock(in winScreenLockInputs) (protocol.ScreenLockValue, bool) {
	type candidate struct {
		mechanism string
		timeout   int
		grace     *int
	}
	var best *candidate
	consider := func(c candidate) {
		if c.timeout > 0 && (best == nil || c.timeout < best.timeout) {
			best = &c
		}
	}
	if in.InactivityTimeoutSecs != nil && *in.InactivityTimeoutSecs > 0 && *in.InactivityTimeoutSecs < 1<<31 {
		consider(candidate{mechanism: protocol.MechanismInactivityPolicy, timeout: int(*in.InactivityTimeoutSecs), grace: ptr(0)})
	}
	if !in.HasUser && best == nil {
		return protocol.ScreenLockValue{}, false
	}
	if in.HasUser && in.SaverActive == "1" && in.SaverSecure == "1" && strings.TrimSpace(in.SaverExe) != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(in.SaverTimeout)); err == nil && n > 0 {
			var grace *int
			if g, err := strconv.Atoi(strings.TrimSpace(in.GracePeriod)); err == nil && g >= 0 {
				grace = ptr(g)
			}
			consider(candidate{mechanism: protocol.MechanismScreensaver, timeout: n, grace: grace})
		}
	}
	if best == nil {
		v := protocol.ScreenLockValue{Enabled: false}
		if in.HasUser && in.SaverActive == "1" && strings.TrimSpace(in.SaverExe) != "" {
			v.PasswordRequired = ptr(in.SaverSecure == "1")
		}
		return v, true
	}
	return protocol.ScreenLockValue{
		Enabled:          true,
		Mechanism:        ptr(best.mechanism),
		TimeoutSeconds:   ptr(best.timeout),
		PasswordRequired: ptr(true),
		GraceSeconds:     best.grace,
	}, true
}
