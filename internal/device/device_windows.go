//go:build windows

package device

import (
	"context"
	"encoding/json"
	"strconv"

	"golang.org/x/sys/windows/registry"

	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
)

const psHardware = "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; $r=@{}; " +
	"try { $b = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop; $r.serial=[string]$b.SerialNumber } catch {}; " +
	"try { $c = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop; $r.manufacturer=[string]$c.Manufacturer; $r.model=[string]$c.Model } catch {}; " +
	"ConvertTo-Json -Compress -InputObject $r"

func platformDevice(ctx context.Context, r runner.Runner) protocol.Device {
	d := protocol.Device{OS: protocol.OS{Family: "windows", Name: "Windows"}}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		product, _, _ := k.GetStringValue("ProductName")
		build, _, _ := k.GetStringValue("CurrentBuild")
		version, _, _ := k.GetStringValue("DisplayVersion")
		if version == "" {
			version, _, _ = k.GetStringValue("ReleaseId")
		}
		if product != "" {
			d.OS.Name = windowsProductName(product, build)
		}
		d.OS.Version = version
		d.OS.Build = build
		if ubr, _, err := k.GetIntegerValue("UBR"); err == nil && build != "" {
			d.OS.Build = build + "." + strconv.FormatUint(ubr, 10)
		}
		k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		if guid, _, err := k.GetStringValue("MachineGuid"); err == nil {
			d.MachineIDHash = hashMachineID(guid)
		}
		k.Close()
	}
	out, err := r.Run(ctx, runner.Cmd{Name: "powershell", Args: []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", psHardware}})
	if err == nil && out.ExitCode == 0 {
		var hw struct {
			Serial       string `json:"serial"`
			Manufacturer string `json:"manufacturer"`
			Model        string `json:"model"`
		}
		if json.Unmarshal(out.Stdout, &hw) == nil {
			d.SerialNumber, d.Manufacturer, d.Model = hw.Serial, hw.Manufacturer, hw.Model
		}
	}
	return d
}
