//go:build windows

package device

import "github.com/Genroks/genroks-agents/internal/protocol"

// Windows device facts are not implemented yet. See docs/checks.md.
func platformDevice() protocol.Device {
	return protocol.Device{OS: protocol.OS{Family: "windows", Name: "Windows", Version: "unknown"}}
}

var _ = hashMachineID
