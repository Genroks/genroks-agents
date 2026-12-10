// Package device reads identity and operating system facts about this
// machine. They are used to show the device in Genroks and to match it to an
// existing computer there. Nothing here is user content.
package device

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"runtime"
	"strings"

	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
)

// Collect returns the device block of a report. Optional facts that cannot
// be read (serial number, model) are left empty, never invented.
func Collect(ctx context.Context, r runner.Runner) protocol.Device {
	d := platformDevice(ctx, r)
	if h, err := os.Hostname(); err == nil {
		d.Hostname = clean(h, 253)
	}
	if d.Hostname == "" {
		d.Hostname = "unknown"
	}
	d.OS.Arch = arch()
	d.OS.Name = orDefault(clean(d.OS.Name, 128), "unknown")
	d.OS.Version = orDefault(clean(d.OS.Version, 64), "unknown")
	d.OS.Build = clean(d.OS.Build, 128)
	d.Manufacturer = clean(d.Manufacturer, 128)
	d.Model = clean(d.Model, 128)
	d.SerialNumber = sanitizeSerial(d.SerialNumber)
	return d
}

func arch() string {
	switch runtime.GOARCH {
	case "amd64", "arm64":
		return runtime.GOARCH
	default:
		return "other"
	}
}

// hashMachineID returns the value sent as machine_id_hash. Vendors treat the
// raw machine id as confidential, so only this app-specific hash leaves the device.
func hashMachineID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("genroks-agent-machine-id-v1:" + strings.ToLower(raw)))
	return hex.EncodeToString(sum[:])
}

// placeholderSerials are values firmware vendors leave in the serial field.
var placeholderSerials = map[string]bool{
	"to be filled by o.e.m.": true, "default string": true, "system serial number": true,
	"chassis serial number": true, "serial number": true, "not specified": true, "not applicable": true,
	"none": true, "n/a": true, "na": true, "unknown": true, "invalid": true, "0": true, "123456789": true,
	"0123456789": true, "xxxxxxxxxxxx": true, "empty": true, "oem": true,
}

// sanitizeSerial drops placeholder serial numbers, so they never match
// unrelated computers in Genroks.
func sanitizeSerial(s string) string {
	s = clean(s, 128)
	if s == "" || placeholderSerials[strings.ToLower(s)] {
		return ""
	}
	if strings.Trim(s, "0 .-") == "" {
		return "" // only zeros and separators
	}
	return s
}

// clean trims, removes control characters and caps the length.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
