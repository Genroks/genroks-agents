//go:build windows

package collector

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
)

func platformAllowlist() runner.Allowlist {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		sys = `C:\Windows\System32`
	}
	return runner.Allowlist{
		"powershell": {filepath.Join(sys, "WindowsPowerShell", "v1.0", "powershell.exe")},
	}
}

func platformCollectors() []Collector {
	return []Collector{
		Func{protocol.CheckDiskEncryption, "1", diskEncryptionWindows},
		Func{protocol.CheckScreenLock, "1", screenLockWindows},
		Func{protocol.CheckFirewall, "1", firewallWindows},
		Func{protocol.CheckEndpointProtection, "1", endpointProtectionWindows},
		Func{protocol.CheckOSUpdates, "1", osUpdatesWindows},
	}
}

// psPrelude makes every script quiet and its output UTF-8 JSON.
const psPrelude = "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; "

// The scripts are fixed text compiled into the agent. They only read, use
// no double quotes (so command line quoting cannot change them) and print
// one line of JSON.
const (
	psBitLocker = psPrelude +
		"try { $v = @(Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -ErrorAction Stop | Select-Object DriveLetter,VolumeType,ProtectionStatus,ConversionStatus); " +
		"ConvertTo-Json -Compress -Depth 4 -InputObject @{ok=$true; sys=$env:SystemDrive; volumes=$v} } " +
		"catch { ConvertTo-Json -Compress -InputObject @{ok=$false; category=[string]$_.CategoryInfo.Category} }"

	psFirewall = psPrelude +
		"try { $p = New-Object -ComObject HNetCfg.FwPolicy2; " +
		"ConvertTo-Json -Compress -InputObject @{ok=$true; domain=[bool]$p.FirewallEnabled(1); private=[bool]$p.FirewallEnabled(2); public=[bool]$p.FirewallEnabled(4)} } " +
		"catch { ConvertTo-Json -Compress -InputObject @{ok=$false; category=[string]$_.CategoryInfo.Category} }"

	psProtection = psPrelude + "$r=@{}; " +
		"try { $r.sc = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | Select-Object displayName,productState) } catch { $r.scError=[string]$_.CategoryInfo.Category }; " +
		"try { $m = Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpComputerStatus -ErrorAction Stop; " +
		"$r.defender=@{am=$m.AMServiceEnabled; rtp=$m.RealTimeProtectionEnabled; age=$m.AntivirusSignatureAge; mode=[string]$m.AMRunningMode} } catch { $r.defenderError=[string]$_.CategoryInfo.Category }; " +
		"ConvertTo-Json -Compress -Depth 4 -InputObject $r"

	psUpdates = psPrelude +
		"try { $res = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results; $s = $res.LastSearchSuccessDate; $i = $res.LastInstallationSuccessDate; " +
		"ConvertTo-Json -Compress -InputObject @{ok=$true; search=$(if ($s) { $s.ToString('yyyy-MM-ddTHH:mm:ss') + 'Z' } else { '' }); install=$(if ($i) { $i.ToString('yyyy-MM-ddTHH:mm:ss') + 'Z' } else { '' })} } " +
		"catch { ConvertTo-Json -Compress -InputObject @{ok=$false; category=[string]$_.CategoryInfo.Category} }"
)

// runPowerShell runs a fixed script and returns its JSON output.
func runPowerShell(ctx context.Context, env *Env, script string) ([]byte, error) {
	out, err := env.Run.Run(ctx, runner.Cmd{Name: "powershell", Args: []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script}})
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 {
		return nil, errPowerShell
	}
	return out.Stdout, nil
}

var errPowerShell = errors.New("powershell failed")

func diskEncryptionWindows(ctx context.Context, env *Env) Result {
	data, err := runPowerShell(ctx, env, psBitLocker)
	if err != nil {
		return FromError(err)
	}
	return parseBitLocker(data)
}

func firewallWindows(ctx context.Context, env *Env) Result {
	data, err := runPowerShell(ctx, env, psFirewall)
	if err != nil {
		return FromError(err)
	}
	return parseWindowsFirewall(data)
}

func endpointProtectionWindows(ctx context.Context, env *Env) Result {
	data, err := runPowerShell(ctx, env, psProtection)
	if err != nil {
		return FromError(err)
	}
	services := map[string]serviceState{}
	for _, e := range windowsEDRServices {
		services[e.Service] = queryService(e.Service)
	}
	return parseWindowsProtection(data, services)
}

func osUpdatesWindows(ctx context.Context, env *Env) Result {
	in := winUpdateInputs{}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`, registry.QUERY_VALUE); err == nil {
		in.NoAutoUpdate = regInt(k, "NoAutoUpdate")
		in.AUOptions = regInt(k, "AUOptions")
		k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\WindowsUpdate\UX\Settings`, registry.QUERY_VALUE); err == nil {
		if s, _, err := k.GetStringValue("PauseUpdatesExpiryTime"); err == nil {
			in.PausedUntil = parsePauseDate(s)
		}
		k.Close()
	}
	in.ServiceDisabled = serviceDisabled("wuauserv")
	in.RebootRequired = regKeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`) ||
		regKeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`)

	data, err := runPowerShell(ctx, env, psUpdates)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return TimedOut()
		}
		data = nil // the dates are optional
	}
	in.UpdateDates = data
	return Collected(windowsUpdatesValue(in, env.Now()))
}

// screenLockWindows reads the machine inactivity limit and the console
// user's screen saver settings from their loaded registry hive.
func screenLockWindows(ctx context.Context, env *Env) Result {
	in := winScreenLockInputs{}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, registry.QUERY_VALUE); err == nil {
		in.InactivityTimeoutSecs = regInt(k, "InactivityTimeoutSecs")
		k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, registry.QUERY_VALUE); err == nil {
		in.GracePeriod = regString(k, "ScreenSaverGracePeriod")
		k.Close()
	}

	u, err := env.Console(ctx)
	if err != nil {
		return FromError(err)
	}
	if u != nil && strings.HasPrefix(u.UID, "S-1-5-21-") {
		in.HasUser = true
		values := map[string]*string{
			"ScreenSaveActive":    &in.SaverActive,
			"ScreenSaverIsSecure": &in.SaverSecure,
			"ScreenSaveTimeOut":   &in.SaverTimeout,
			"SCRNSAVE.EXE":        &in.SaverExe,
		}
		// User settings first, then policy values, which win.
		for _, path := range []string{
			u.UID + `\Control Panel\Desktop`,
			u.UID + `\Software\Policies\Microsoft\Windows\Control Panel\Desktop`,
		} {
			k, err := registry.OpenKey(registry.USERS, path, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			for name, dst := range values {
				if s := regString(k, name); s != "" {
					*dst = s
				}
			}
			k.Close()
		}
	}
	v, ok := windowsScreenLock(in)
	if !ok {
		return Unavailable(protocol.ReasonNoUserSession)
	}
	return Collected(v)
}

func regInt(k registry.Key, name string) *uint64 {
	if n, _, err := k.GetIntegerValue(name); err == nil {
		return &n
	}
	if s, _, err := k.GetStringValue(name); err == nil {
		if n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil {
			return &n
		}
	}
	return nil
}

func regString(k registry.Key, name string) string {
	if s, _, err := k.GetStringValue(name); err == nil {
		return s
	}
	if n, _, err := k.GetIntegerValue(name); err == nil {
		return strconv.FormatUint(n, 10)
	}
	return ""
}

func regKeyExists(path string) bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	k.Close()
	return true
}

// openService opens a service with query rights only.
func openService(name string) (windows.Handle, func(), error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, nil, err
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		windows.CloseServiceHandle(scm)
		return 0, nil, err
	}
	svc, err := windows.OpenService(scm, n, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		windows.CloseServiceHandle(scm)
		return 0, nil, err
	}
	return svc, func() { windows.CloseServiceHandle(svc); windows.CloseServiceHandle(scm) }, nil
}

func queryService(name string) serviceState {
	svc, done, err := openService(name)
	if err != nil {
		return serviceState{}
	}
	defer done()
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svc, &st); err != nil {
		return serviceState{Installed: true}
	}
	return serviceState{Installed: true, Running: st.CurrentState == windows.SERVICE_RUNNING}
}

func serviceDisabled(name string) bool {
	svc, done, err := openService(name)
	if err != nil {
		return false
	}
	defer done()
	var needed uint32
	_ = windows.QueryServiceConfig(svc, nil, 0, &needed)
	if needed == 0 {
		return false
	}
	buf := make([]byte, needed)
	cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	if err := windows.QueryServiceConfig(svc, cfg, needed, &needed); err != nil {
		return false
	}
	return cfg.StartType == windows.SERVICE_DISABLED
}
