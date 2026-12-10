package collector

import (
	"testing"
	"time"

	"github.com/Genroks/genroks-agents/internal/protocol"
)

func diskValue(t *testing.T, r Result) protocol.DiskEncryptionValue {
	t.Helper()
	if r.Status != protocol.StatusCollected {
		t.Fatalf("status = %s %s", r.Status, r.Reason)
	}
	return r.Value.(protocol.DiskEncryptionValue)
}

func TestLsblkLuksRootWithBootAndLoop(t *testing.T) {
	v := diskValue(t, parseLsblk([]byte(`{"blockdevices":[
	  {"name":"nvme0n1","type":"disk","fstype":null,"mountpoints":[null],"children":[
	    {"name":"nvme0n1p1","type":"part","fstype":"vfat","mountpoints":["/boot/efi"]},
	    {"name":"nvme0n1p2","type":"part","fstype":"ext4","mountpoints":["/boot"]},
	    {"name":"nvme0n1p3","type":"part","fstype":"crypto_LUKS","mountpoints":[null],"children":[
	      {"name":"dm_crypt-0","type":"crypt","fstype":"LVM2_member","mountpoints":[null],"children":[
	        {"name":"ubuntu--vg-ubuntu--lv","type":"lvm","fstype":"ext4","mountpoints":["/"]}
	      ]}
	    ]}
	  ]},
	  {"name":"loop0","type":"loop","fstype":"squashfs","mountpoints":["/snap/core22/1"]}
	]}`)))
	if !v.Encrypted || v.Protection != "on" || v.Method != "luks" {
		t.Fatalf("got %+v", v)
	}
	if len(v.Volumes) != 1 || v.Volumes[0].Mount != "/" {
		t.Fatalf("boot, EFI and loop mounts must be ignored: %+v", v.Volumes)
	}
}

func TestLsblkBtrfsSubvolumesUseMountpoints(t *testing.T) {
	// MOUNTPOINT (singular) would only show /home here and miss the root.
	v := diskValue(t, parseLsblk([]byte(`{"blockdevices":[
	  {"name":"sda","type":"disk","mountpoints":[null],"children":[
	    {"name":"sda2","type":"part","fstype":"crypto_LUKS","mountpoints":[null],"children":[
	      {"name":"luks-1","type":"crypt","fstype":"btrfs","mountpoints":["/home","/"]}
	    ]}
	  ]}
	]}`)))
	if !v.Encrypted || v.Protection != "on" || len(v.Volumes) != 2 {
		t.Fatalf("got %+v", v)
	}
}

func TestLsblkOldMountpointColumnAndPlainRoot(t *testing.T) {
	v := diskValue(t, parseLsblk([]byte(`{"blockdevices":[
	  {"name":"sda","type":"disk","fstype":null,"mountpoint":null,"children":[
	    {"name":"sda1","type":"part","fstype":"ext4","mountpoint":"/"},
	    {"name":"sda2","type":"part","fstype":"swap","mountpoint":"[SWAP]"}
	  ]}
	]}`)))
	if v.Encrypted || v.Protection != "off" || v.Method != "" {
		t.Fatalf("got %+v", v)
	}
}

func TestLsblkEncryptedRootButPlainHomeIsPartial(t *testing.T) {
	v := diskValue(t, parseLsblk([]byte(`{"blockdevices":[
	  {"name":"sda","type":"disk","mountpoints":[null],"children":[
	    {"name":"sda1","type":"part","fstype":"crypto_LUKS","mountpoints":[null],"children":[
	      {"name":"root","type":"crypt","fstype":"ext4","mountpoints":["/"]}
	    ]},
	    {"name":"sda2","type":"part","fstype":"ext4","mountpoints":["/home"]}
	  ]}
	]}`)))
	if !v.Encrypted || v.Protection != "partial" {
		t.Fatalf("got %+v", v)
	}
}

func TestLsblkUnknownLayoutIsUnsupportedNeverUnencrypted(t *testing.T) {
	r := parseLsblk([]byte(`{"blockdevices":[{"name":"sda","type":"disk","fstype":"zfs_member","mountpoints":[null]}]}`))
	if r.Status != protocol.StatusUnsupported || r.Reason != protocol.ReasonConfiguration || r.Value != nil {
		t.Fatalf("got %+v", r)
	}
	if r := parseLsblk([]byte("not json")); r.Status != protocol.StatusError || r.Reason != protocol.ReasonParseFailed {
		t.Fatalf("got %+v", r)
	}
}

func TestUFWStatus(t *testing.T) {
	if a, ok := parseUFWStatus([]byte("Status: active\n\nTo Action From\n")); !ok || !a {
		t.Fatal("active")
	}
	if a, ok := parseUFWStatus([]byte("Status: inactive\n")); !ok || a {
		t.Fatal("inactive")
	}
	if _, ok := parseUFWStatus([]byte("ERROR: You need to be root to run this script\n")); ok {
		t.Fatal("error output must not parse")
	}
}

func TestNftAndIptables(t *testing.T) {
	drop := []byte(`{"nftables":[{"metainfo":{"version":"1.0.9"}},{"table":{"family":"inet","name":"filter"}},
	  {"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","prio":0,"policy":"drop"}},
	  {"chain":{"family":"ip","table":"filter","name":"DOCKER-USER"}}]}`)
	if ok, err := nftFiltersInput(drop); err != nil || !ok {
		t.Fatalf("drop policy: %v %v", ok, err)
	}
	accept := []byte(`{"nftables":[{"chain":{"hook":"input","policy":"accept"}},{"chain":{"hook":"forward","policy":"drop"}}]}`)
	if ok, _ := nftFiltersInput(accept); ok {
		t.Fatal("a forward drop policy (Docker) is not a host firewall")
	}
	if !iptablesInputPolicyDrops([]byte("-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n")) {
		t.Fatal("iptables drop")
	}
	if iptablesInputPolicyDrops([]byte("-P INPUT ACCEPT\n")) {
		t.Fatal("iptables accept")
	}
}

func TestGnomeScreenLock(t *testing.T) {
	if n, ok := parseGUint([]byte("uint32 300\n")); !ok || n != 300 {
		t.Fatal("parseGUint")
	}
	if b, ok := parseGBool([]byte("true\n")); !ok || !b {
		t.Fatal("parseGBool")
	}
	v := gnomeScreenLock(gnomeSettings{LockEnabled: true, IdleDelaySeconds: 300, LockDelaySeconds: 30})
	if !v.Enabled || *v.TimeoutSeconds != 300 || *v.GraceSeconds != 30 || !*v.PasswordRequired {
		t.Fatalf("got %+v", v)
	}
	never := gnomeScreenLock(gnomeSettings{LockEnabled: true, IdleDelaySeconds: 0})
	if never.Enabled || never.TimeoutSeconds != nil {
		t.Fatalf("idle-delay 0 never locks: %+v", never)
	}
	blocked := gnomeScreenLock(gnomeSettings{LockEnabled: true, IdleDelaySeconds: 300, LockScreenBlocked: true})
	if blocked.Enabled || *blocked.PasswordRequired {
		t.Fatalf("lockdown disables locking: %+v", blocked)
	}
}

func TestKDEScreenLock(t *testing.T) {
	def := kdeScreenLock(nil, nil)
	if !def.Enabled || *def.TimeoutSeconds != 300 || *def.GraceSeconds != 5 {
		t.Fatalf("KDE defaults: %+v", def)
	}
	user := kdeScreenLock([]byte("[Daemon]\nTimeout=10\n"), []byte("[Daemon]\nLockGrace=0\nTimeout=2\n"))
	if *user.TimeoutSeconds != 120 || *user.GraceSeconds != 0 {
		t.Fatalf("user file wins: %+v", user)
	}
	off := kdeScreenLock(nil, []byte("[Daemon][$i]\nAutolock=false\n"))
	if off.Enabled || off.TimeoutSeconds != nil {
		t.Fatalf("Autolock=false: %+v", off)
	}
}

func TestAptParsing(t *testing.T) {
	cfg := parseAptConfig([]byte("APT \"\";\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n"))
	if !aptPeriodicOn(cfg["APT::Periodic::Update-Package-Lists"]) || aptPeriodicOn(cfg["APT::Periodic::Unattended-Upgrade"]) || aptPeriodicOn(cfg["missing"]) {
		t.Fatalf("cfg = %v", cfg)
	}
	sim := []byte(`NOTE: This is only a simulation!
Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst firefox [1:1snap1] (1:1snap1-0ubuntu5 Ubuntu:24.04/noble-updates [amd64])
Inst openssl [3.0.11-1~deb12u2] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])
Conf libssl3t64 (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates [amd64])
`)
	total, sec := parseAptSimulation(sim)
	if total != 3 || sec != 2 {
		t.Fatalf("total=%d security=%d", total, sec)
	}
}

func TestLastDpkgUpgrade(t *testing.T) {
	log := []byte("2026-12-08 10:00:00 upgrade old:amd64 1 2\n2026-12-09 06:31:12 upgrade libssl3:amd64 1 2\n2026-12-09 06:31:13 status installed libssl3:amd64 2\n")
	got := lastDpkgUpgrade(log, time.UTC)
	if got == nil || !got.Equal(time.Date(2026, 12, 9, 6, 31, 12, 0, time.UTC)) {
		t.Fatalf("got %v", got)
	}
	if lastDpkgUpgrade([]byte("2026-12-09 06:31:13 status installed x 1\n"), time.UTC) != nil {
		t.Fatal("no upgrade lines")
	}
}

func TestDetectProducts(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	sig := now.Add(-48 * time.Hour)
	exists := func(p string) bool { return p == "/usr/sbin/clamd" }
	modTime := func(p string) *time.Time {
		if p == "/var/lib/clamav/daily.cld" {
			return &sig
		}
		return nil
	}
	got := detectProducts(linuxProducts, map[string]bool{"clamd": true}, exists, modTime, now)
	if len(got) != 1 || got[0].Name != "ClamAV" || !*got[0].Running || *got[0].RealtimeProtection || *got[0].SignatureAgeDays != 2 {
		t.Fatalf("got %+v", got)
	}
	none := detectProducts(linuxProducts, map[string]bool{"bash": true}, func(string) bool { return false }, modTime, now)
	if len(none) != 0 || none == nil {
		t.Fatalf("nothing detected must be an empty list, got %#v", none)
	}
}
