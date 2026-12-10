// Package device reads identity and OS facts about this machine.
package device

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"runtime"

	"github.com/Genroks/genroks-agents/internal/protocol"
)

// Collect returns the device block of a report. Missing optional facts
// (serial number, model) are left empty, never invented.
func Collect() protocol.Device {
	d := platformDevice()
	if h, err := os.Hostname(); err == nil && h != "" {
		d.Hostname = h
	}
	if d.Hostname == "" {
		d.Hostname = "unknown"
	}
	d.OS.Arch = arch()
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

// hashMachineID returns the value sent as machine_id_hash. The raw OS machine
// id is considered confidential by its vendors, so only this app-specific
// hash leaves the device.
func hashMachineID(raw string) string {
	sum := sha256.Sum256([]byte("genroks-agent-v1:" + raw))
	return hex.EncodeToString(sum[:])
}
