//go:build linux

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"sort"

	"github.com/Genroks/genroks-agents/internal/protocol"
	"github.com/Genroks/genroks-agents/internal/runner"
)

// diskEncryption reports whether the root volume sits on an encrypted device
// mapper volume (LUKS or plain dm-crypt), using lsblk. It does not read keys,
// headers or volume contents. Other schemes (ZFS native encryption, fscrypt,
// eCryptfs home folders) are not recognised: when the root volume cannot be
// classified the check reports "unsupported", never "not encrypted".
type diskEncryption struct{}

func (diskEncryption) ID() string      { return protocol.CheckDiskEncryption }
func (diskEncryption) Version() string { return "1" }

func (diskEncryption) Collect(ctx context.Context, env Env) Result {
	out, err := env.Run.Run(ctx, "lsblk", "-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT")
	if err != nil {
		if errors.Is(err, runner.ErrNotFound) {
			return Result{Status: protocol.StatusError, ErrorCategory: protocol.ErrToolMissing}
		}
		return Result{Status: protocol.StatusError, ErrorCategory: protocol.ErrCommandFailed}
	}
	return parseLsblk(out)
}

type lsblkNode struct {
	Name       string      `json:"name"`
	Type       string      `json:"type"`
	FSType     *string     `json:"fstype"`
	Mountpoint *string     `json:"mountpoint"`
	Children   []lsblkNode `json:"children"`
}

func parseLsblk(data []byte) Result {
	var doc struct {
		BlockDevices []lsblkNode `json:"blockdevices"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return Result{Status: protocol.StatusError, ErrorCategory: protocol.ErrParseFailed}
	}

	var (
		volumes   []protocol.Volume
		rootFound bool
		rootEnc   bool
		method    string
	)

	var walk func(n lsblkNode, underCrypt bool, luks bool)
	walk = func(n lsblkNode, underCrypt bool, luks bool) {
		isCrypt := underCrypt || n.Type == "crypt"
		isLuks := luks || (n.FSType != nil && *n.FSType == "crypto_LUKS")
		if n.Mountpoint != nil && *n.Mountpoint != "" && n.Type != "loop" && (*n.Mountpoint)[0] == '/' {
			volumes = append(volumes, protocol.Volume{Mount: *n.Mountpoint, Encrypted: isCrypt})
			if *n.Mountpoint == "/" {
				rootFound = true
				rootEnc = isCrypt
				if isCrypt {
					method = "dm-crypt"
					if isLuks {
						method = "luks"
					}
				}
			}
		}
		for _, c := range n.Children {
			walk(c, isCrypt, isLuks)
		}
	}
	for _, d := range doc.BlockDevices {
		walk(d, false, false)
	}

	if !rootFound {
		// Container, live system or an unrecognised layout. We do not guess.
		return Result{Status: protocol.StatusUnsupported}
	}

	sort.Slice(volumes, func(i, j int) bool { return volumes[i].Mount < volumes[j].Mount })
	if len(volumes) > 16 {
		volumes = volumes[:16]
	}

	value := protocol.DiskEncryptionValue{Encrypted: rootEnc, Protection: "off", Volumes: volumes}
	if rootEnc {
		value.Protection = "on"
		value.Method = method
	}
	return Result{Status: protocol.StatusCollected, Value: value}
}
