# Check catalog

Every check the agent can run: why it exists, what is collected, how, with which permissions, and what is known to be limited. Methods marked **(verify)** are the planned approach and must be confirmed on real devices before the collector is marked done.

Legend for status: `done` (implemented and tested), `planned`, `later`.

Evidence mapping uses Genroks test and evidence identifiers and is finalized with the platform team. See [backend-integration.md](backend-integration.md).

## Summary

| Check id | Purpose | Windows | macOS | Linux | v1 status |
|---|---|---|---|---|---|
| `disk_encryption` | Data at rest is protected on lost or stolen devices | planned | planned | **done** (LUKS, dm-crypt on root) | in progress |
| `screen_lock` | Unattended devices lock automatically | planned | planned | planned | planned |
| `firewall` | A host firewall is enabled | planned | planned | planned | planned |
| `endpoint_protection` | Antivirus or EDR is present and running | planned | planned | planned | planned |
| `os_updates` | OS is patched and auto updates are on | planned | planned | planned | planned |
| device facts | Identify the device and match it to an Asset | stub | stub | **done** | in progress |

## disk_encryption

Value: `encrypted` (system volume), `protection` (`on`, `off`, `suspended`, `partial`, `unknown`), `method`, `volumes[]`.

| OS | Method | Permissions | Limits |
|---|---|---|---|
| Windows | BitLocker through the `Win32_EncryptableVolume` WMI class, or `manage-bde -status` **(verify)**. Report `suspended` protection honestly | Administrator | Device Encryption on Home editions needs separate handling. Third-party full disk encryption is not recognized |
| macOS | `fdesetup status` **(verify)** | May need root | FileVault only. Never collect recovery keys |
| Linux | **done:** `lsblk -J` and detection of a `crypt` device above the root mount. LUKS versus plain dm-crypt is distinguished by the parent `crypto_LUKS` signature | None for `lsblk` | ZFS native encryption, fscrypt and eCryptfs are not recognized. When the root volume cannot be classified (containers, live systems, ZFS) the result is `unsupported`, never "not encrypted" |

Never collected: recovery keys, key material, volume contents.

## screen_lock

Value: `enabled`, `timeout_seconds`, `password_required`, `grace_seconds`. The threshold is policy, so the agent reports the raw number.

| OS | Method | Context | Limits |
|---|---|---|---|
| Windows | User screen saver settings and the machine inactivity policy in the registry, plus the lock-on-resume setting **(verify)** | user (and system for policy) | Several overlapping mechanisms. Report what applies, `null` where unknown |
| macOS | Screen saver and lock settings through `defaults` for the console user, or configuration profile values **(verify)** | user | Behavior changed across macOS versions. Reliability varies. Report unknown rather than guess |
| Linux | GNOME: `gsettings` for idle delay and lock settings. KDE: `kscreenlockerrc` **(verify)** | user | Needs the user's session bus. Other desktops: `unsupported` |

## firewall

Value: `enabled`, `provider`, optional per-profile state.

| OS | Method | Permissions | Limits |
|---|---|---|---|
| Windows | Windows Defender Firewall profiles (Domain, Private, Public) **(verify)** | Administrator or SYSTEM | Third-party firewalls registered with Security Center are a later addition |
| macOS | Application Firewall global state through `socketfilterfw` **(verify)** | None or root | `pf` is not evaluated |
| Linux | `ufw`, `firewalld` or `nftables` state **(verify)** | Root for most tools | Many distributions ship no active firewall. Report `provider: "unknown"` and `enabled: false` only when a tool was positively checked |

## endpoint_protection

Value: a list of detected products with `kind` (`av`, `edr`, `both`), `running`, `realtime_protection`, `signature_age_days`. An empty list is a valid result. Installation alone is never reported as protection.

| OS | Method | Limits |
|---|---|---|
| Windows | Microsoft Defender status and the Security Center product registry **(verify)** | Security Center is not available on Windows Server |
| macOS | Presence and state of a fixed list of known products. The built-in protection is reported as such **(verify)** | The list must be maintained |
| Linux | A fixed list of known products and their services **(verify)** | Many Linux machines legitimately have none |

The product list is a fixed allowlist in the agent. It does not scan the file system.

## os_updates

Value: `auto_updates_enabled`, `pending_security_updates`, `reboot_pending`, `last_update_check_at`. Whether the OS version is still supported is decided in the backend from a maintained lifecycle catalog.

| OS | Method | Limits |
|---|---|---|
| Windows | Windows Update policy and registry state, pending reboot flags **(verify)** | Exact pending counts may need the Windows Update Agent API |
| macOS | Software Update preferences, last check time **(verify)** | `softwareupdate -l` is slow and needs the network, avoided in v1 |
| Linux | Debian and Ubuntu: unattended-upgrades configuration, `reboot-required`, last apt update stamp **(verify)**. Other families later | Pending counts are best effort |

## Device facts

Hostname, OS family, name, version, build and architecture, plus where available serial number, model and a hashed machine id. They exist to identify the device and match it to an existing Genroks Asset (serial number first, then machine id hash). Hostnames are mutable and are not used as the identity.

## Not in v1 (candidates)

Password manager presence, installed software inventory (only against an approved or prohibited list, never a full inventory), secure boot, TPM, SIP and Gatekeeper, SELinux and AppArmor, backup status, remote login and SSH exposure, local account hardening, time synchronization on servers. Each needs a stated compliance purpose before it is added.

## Adding a check

1. Define the value in `protocol/v1/report.schema.json` and add an example.
2. Add the Go type in `internal/protocol`.
3. Implement the collector per OS in `internal/collector`, with a parser test over captured real output.
4. Add the tools it needs to the platform allowlist.
5. Update this page, [privacy.md](privacy.md) if anything new is read, the changelog, and [progress.md](progress.md).
