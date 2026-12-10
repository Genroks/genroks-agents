//go:build linux

package device

import (
	"bufio"
	"os"
	"strings"

	"github.com/Genroks/genroks-agents/internal/protocol"
)

func platformDevice() protocol.Device {
	d := protocol.Device{
		OS: protocol.OS{Family: "linux", Name: "Linux", Version: "unknown"},
	}
	if name, version, build := parseOSRelease("/etc/os-release"); name != "" {
		d.OS.Name = name
		if version != "" {
			d.OS.Version = version
		}
		d.OS.Build = build
	}
	d.SerialNumber = readTrim("/sys/class/dmi/id/product_serial") // usually root only
	d.Model = readTrim("/sys/class/dmi/id/product_name")
	if id := readTrim("/etc/machine-id"); id != "" {
		d.MachineIDHash = hashMachineID(id)
	}
	return d
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func parseOSRelease(path string) (name, version, build string) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", ""
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "NAME":
			name = v
		case "VERSION_ID":
			version = v
		case "BUILD_ID":
			build = v
		}
	}
	return name, version, build
}
