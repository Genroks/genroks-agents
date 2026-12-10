//go:build windows

package collector

import (
	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
)

func platformAllowlist() runner.Allowlist { return runner.Allowlist{} }

// Windows collectors are not implemented yet. See docs/checks.md.
func platformCollectors() []Collector {
	return []Collector{
		Unsupported(protocol.CheckDiskEncryption),
		Unsupported(protocol.CheckScreenLock),
		Unsupported(protocol.CheckFirewall),
		Unsupported(protocol.CheckEndpointProtector),
		Unsupported(protocol.CheckOSUpdates),
	}
}
