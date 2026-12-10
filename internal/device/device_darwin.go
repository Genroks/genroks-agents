//go:build darwin

package device

import "github.com/Genroks/genroks-agents/internal/protocol"

// macOS device facts are not implemented yet. See docs/checks.md.
func platformDevice() protocol.Device {
	return protocol.Device{OS: protocol.OS{Family: "macos", Name: "macOS", Version: "unknown"}}
}

var _ = hashMachineID
