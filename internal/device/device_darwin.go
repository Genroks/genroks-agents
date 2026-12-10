//go:build darwin

package device

import (
	"context"
	"os"
	"syscall"

	"github.com/Genroks/genroks-agents/internal/plist"
	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
)

func platformDevice(ctx context.Context, r runner.Runner) protocol.Device {
	d := protocol.Device{OS: protocol.OS{Family: "macos", Name: "macOS"}, Manufacturer: "Apple"}
	// The file is read directly, so compatibility shims for old apps cannot change the version.
	if data, err := os.ReadFile("/System/Library/CoreServices/SystemVersion.plist"); err == nil {
		if p, err := plist.Parse(data); err == nil {
			if v := p.String("ProductName"); v != "" {
				d.OS.Name = v
			}
			d.OS.Version = p.String("ProductVersion")
			d.OS.Build = p.String("ProductBuildVersion")
		}
	}
	if model, err := syscall.Sysctl("hw.model"); err == nil {
		d.Model = model
	}
	if out, err := r.Run(ctx, runner.Cmd{Name: "ioreg", Args: []string{"-rd1", "-c", "IOPlatformExpertDevice"}}); err == nil && out.ExitCode == 0 {
		serial, uuid := parseIoreg(out.Stdout)
		d.SerialNumber = serial
		d.MachineIDHash = hashMachineID(uuid)
	}
	return d
}
