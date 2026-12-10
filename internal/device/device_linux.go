//go:build linux

package device

import (
	"context"
	"os"
	"strings"
	"syscall"

	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
)

func platformDevice(context.Context, runner.Runner) protocol.Device {
	d := protocol.Device{OS: protocol.OS{Family: "linux", Name: "Linux"}}
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		d.OS.Name, d.OS.Version = parseOSRelease(data)
	}
	var u syscall.Utsname
	if syscall.Uname(&u) == nil {
		d.OS.Build = charsToString(u.Release[:])
	}
	vendor := readTrim("/sys/class/dmi/id/sys_vendor")
	d.Manufacturer = vendor
	d.Model = dmiModel(vendor, readTrim("/sys/class/dmi/id/product_name"), readTrim("/sys/class/dmi/id/product_version"))
	d.SerialNumber = readTrim("/sys/class/dmi/id/product_serial") // readable by root only
	d.MachineIDHash = hashMachineID(readTrim("/etc/machine-id"))
	return d
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// charsToString converts a NUL-terminated utsname field (int8 or uint8, depending on the architecture).
func charsToString[T int8 | uint8](ca []T) string {
	b := make([]byte, 0, len(ca))
	for _, c := range ca {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}
