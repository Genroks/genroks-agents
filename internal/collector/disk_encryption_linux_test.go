//go:build linux

package collector

import (
	"testing"

	"github.com/Genroks/genroks-agents/internal/protocol"
)

const lsblkLuksRoot = `{
  "blockdevices": [
    {"name":"nvme0n1","type":"disk","fstype":null,"mountpoint":null,"children":[
      {"name":"nvme0n1p1","type":"part","fstype":"vfat","mountpoint":"/boot/efi"},
      {"name":"nvme0n1p2","type":"part","fstype":"crypto_LUKS","mountpoint":null,"children":[
        {"name":"luks-root","type":"crypt","fstype":"ext4","mountpoint":"/"}
      ]}
    ]},
    {"name":"loop0","type":"loop","fstype":"squashfs","mountpoint":"/snap/core/1"}
  ]
}`

const lsblkPlainRoot = `{
  "blockdevices": [
    {"name":"sda","type":"disk","fstype":null,"mountpoint":null,"children":[
      {"name":"sda1","type":"part","fstype":"ext4","mountpoint":"/"}
    ]}
  ]
}`

const lsblkNoRoot = `{"blockdevices":[{"name":"sda","type":"disk","fstype":"zfs_member","mountpoint":null}]}`

func TestParseLsblkLuksRoot(t *testing.T) {
	res := parseLsblk([]byte(lsblkLuksRoot))
	if res.Status != protocol.StatusCollected {
		t.Fatalf("status = %s", res.Status)
	}
	v := res.Value.(protocol.DiskEncryptionValue)
	if !v.Encrypted || v.Protection != "on" || v.Method != "luks" {
		t.Fatalf("unexpected value: %+v", v)
	}
	// The unencrypted EFI partition is reported as such, loop devices are ignored.
	if len(v.Volumes) != 2 {
		t.Fatalf("volumes = %+v", v.Volumes)
	}
}

func TestParseLsblkPlainRootIsNotEncrypted(t *testing.T) {
	res := parseLsblk([]byte(lsblkPlainRoot))
	v := res.Value.(protocol.DiskEncryptionValue)
	if res.Status != protocol.StatusCollected || v.Encrypted || v.Protection != "off" {
		t.Fatalf("unexpected: %+v %+v", res, v)
	}
}

func TestParseLsblkUnknownLayoutIsUnsupportedNotUnencrypted(t *testing.T) {
	res := parseLsblk([]byte(lsblkNoRoot))
	if res.Status != protocol.StatusUnsupported || res.Value != nil {
		t.Fatalf("unknown layout must be unsupported, got %+v", res)
	}
}

func TestParseLsblkGarbage(t *testing.T) {
	res := parseLsblk([]byte("not json"))
	if res.Status != protocol.StatusError || res.ErrorCategory != protocol.ErrParseFailed {
		t.Fatalf("unexpected: %+v", res)
	}
}
