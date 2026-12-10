//go:build linux

package collector

import (
	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
)

func platformAllowlist() runner.Allowlist {
	return runner.Allowlist{
		"lsblk": {"/usr/bin/lsblk", "/bin/lsblk"},
	}
}

func platformCollectors() []Collector {
	return []Collector{
		diskEncryption{},
		Unsupported(protocol.CheckScreenLock),
		Unsupported(protocol.CheckFirewall),
		Unsupported(protocol.CheckEndpointProtector),
		Unsupported(protocol.CheckOSUpdates),
	}
}
