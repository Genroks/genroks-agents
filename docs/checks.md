# Check catalog

Every check: why it exists, what is collected, how, with which rights, and what is known to be limited. A method marked **(verify)** follows the vendor's documented behavior but has not yet been confirmed on a real machine. [testing.md](testing.md) lists what to confirm.

All checks run as root (Linux, macOS) or SYSTEM (Windows). A manual `genroks-agent scan` without administrator rights reports `permission_denied` where rights are needed.

## Summary

| Check | Purpose | Windows | macOS | Linux |
|---|---|---|---|---|
| `disk_encryption` | Data on a lost or stolen device stays protected | BitLocker (CIM) **(verify)** | FileVault (`fdesetup`) **(verify)** | LUKS and dm-crypt (`lsblk`), confirmed |
| `screen_lock` | An unattended device locks itself | inactivity policy or secure screen saver (registry) **(verify)** | lock delay, screen saver, display sleep **(verify)** | GNOME (`gsettings`) confirmed, KDE (config file) **(verify)** |
| `firewall` | A host firewall filters incoming traffic | Windows Defender Firewall, 3 profiles (COM) **(verify)** | Application Firewall (`socketfilterfw`) **(verify)** | ufw, firewalld, nftables, iptables **(verify)** |
| `endpoint_protection` | Malware protection is present and active | Security Center, Defender status, EDR services **(verify)** | XProtect plus known products **(verify)** | known products **(verify)** |
| `os_updates` | Security updates arrive | policy, service, pause, reboot flags, last check and install (registry, COM) **(verify)** | Software Update preferences, install history **(verify)** | apt: unattended-upgrades, pending updates, reboot flag, last upgrade, confirmed |

## disk_encryption

Value: `encrypted` (system volume fully encrypted), `protection` (`on`, `off`, `suspended`, `partial`, `unknown`), `method` (`bitlocker`, `filevault`, `luks`, `dm-crypt`), `volumes` (fixed data volumes with drive letter or mount point).

| OS | How | Notes |
|---|---|---|
| Windows | `Win32_EncryptableVolume` (`root/CIMV2/Security/MicrosoftVolumeEncryption`): `ConversionStatus`, `ProtectionStatus`, `VolumeType` | Fully encrypted with protectors suspended is `suspended` (the key is in the clear). Encrypting or decrypting is `partial`. A fixed data drive with a letter that is not encrypted makes the result `partial`. Hidden and removable volumes are ignored. No BitLocker namespace (some Home editions) is `unsupported` |
| macOS | `fdesetup status` | "FileVault is On" is `on`; encryption or decryption in progress is `partial` |
| Linux | `lsblk -J -o NAME,TYPE,FSTYPE,MOUNTPOINTS` (falls back to `MOUNTPOINT` on util-linux before 2.37) | A data mount is encrypted when a `crypt` device sits between it and the disk: LUKS, plain dm-crypt, LVM on LUKS, LUKS on LVM, Btrfs subvolumes. Boot, EFI, snap, removable and temporary mounts are ignored. ZFS on root, containers and unknown layouts are `unsupported`, never "not encrypted" |

Never read: recovery keys, key material, volume contents.

## screen_lock

Value: `enabled` (locks by itself and needs authentication), `mechanism`, `timeout_seconds` (idle time until the screen locks or blanks), `password_required`, `grace_seconds` (extra delay before the password is needed). Genroks compares `timeout_seconds` plus `grace_seconds` with the company's policy.

| OS | How | Notes |
|---|---|---|
| Windows | `InactivityTimeoutSecs` machine policy (`HKLM\...\Policies\System`); the console user's screen saver (`ScreenSaveActive`, `ScreenSaverIsSecure`, `ScreenSaveTimeOut`, `SCRNSAVE.EXE`) from user settings, then policy, in their loaded hive; `ScreenSaverGracePeriod` | The shorter of the two mechanisms wins. A screen saver set to "(None)" does not lock. Locking only through sleep and "require sign-in on wake" is not evaluated yet, so it shows as not enabled |
| macOS | `sysadminctl -screenLock status` and `defaults -currentHost read com.apple.screensaver idleTime`, both in the console user's session; `pmset -g` displaysleep | A Mac locks when the screen saver starts or the display sleeps, whichever comes first, then asks for the password after the delay |
| Linux GNOME and GNOME-based | `gsettings get` as the user: `org.gnome.desktop.session idle-delay`, `org.gnome.desktop.screensaver lock-enabled` and `lock-delay`, `org.gnome.desktop.lockdown disable-lock-screen` | `idle-delay 0` means never. Confirmed on Ubuntu 24.04 |
| Linux KDE Plasma | `~/.config/kscreenlockerrc` over `/etc/xdg/kscreenlockerrc` over KDE defaults (lock after 5 minutes, 5 seconds grace) | Other desktops (XFCE, Cinnamon, MATE) are `unsupported` for now |

Nobody signed in: `unavailable` (`no_user_session`), unless a Windows machine policy applies to everyone.

## firewall

Value: `enabled`, `provider`, `profiles` (Windows: domain, private, public).

| OS | How | Notes |
|---|---|---|
| Windows | `HNetCfg.FwPolicy2` `FirewallEnabled` per profile (effective state, includes Group Policy) | Enabled only when all three profiles are on. Third-party firewalls registered with Security Center are not evaluated yet |
| macOS | `socketfilterfw --getglobalstate` | State 1 (on) and 2 (block all) count as enabled. The `pf` packet filter is not evaluated |
| Linux | `ufw status`, then `firewall-cmd --state`, then an nftables `input` chain with policy `drop` (`nft -j list ruleset`), then `iptables -S INPUT` policy `DROP` | Docker's forward rules do not count. When nothing filters, `provider` names the installed but inactive front end (`ufw`, `firewalld`) or `none` |

## endpoint_protection

Value: `products[]` with `name`, `vendor`, `kind` (`av`, `edr`, `both`), `builtin`, `running`, `realtime_protection`, `signatures_up_to_date`, `signature_age_days`. An empty list is a valid result. Being installed is never reported as protection: unknown parts are `null`.

| OS | How | Notes |
|---|---|---|
| Windows | `AntiVirusProduct` in `root/SecurityCenter2` (`productState` bits: real-time on, definitions current); `MSFT_MpComputerStatus` for Microsoft Defender (service, real-time, signature age, running mode); services `Sense`, `CSFalconService`, `SentinelAgent` for EDR | Defender in passive mode is reported without real-time protection. Windows Server has no Security Center: Defender status only |
| macOS | XProtect (built in, definitions age from its bundle); known products by app path and process name: Microsoft Defender, CrowdStrike Falcon, SentinelOne, Sophos, Malwarebytes, ESET, Bitdefender | XProtect cannot be switched off by a user, but its running state is not observable, so `running` stays `null`. Genroks policy decides whether built-in protection is enough |
| Linux | known products by install path and process name: ClamAV (real-time = `clamonacc` running, signature age from `daily.cld`), Microsoft Defender for Endpoint, CrowdStrike Falcon, SentinelOne, Sophos, ESET | Many Linux machines have none, which is reported as an empty list |

Process names are compared in memory against the fixed list and never stored or sent. The agent never scans the file system.

## os_updates

Value: `auto_updates_enabled`, `pending_updates`, `pending_security_updates`, `reboot_pending`, `last_update_check_at`, `last_update_installed_at`. Whether the OS version itself is still supported is decided by Genroks from the reported version and build.

| OS | How | Notes |
|---|---|---|
| Windows | Policy `NoAutoUpdate` and `AUOptions`; `wuauserv` disabled; `PauseUpdatesExpiryTime`; reboot flags (`RebootRequired`, `RebootPending`); `Microsoft.Update.AutoUpdate` results for the last search and install | Automatic unless policy disables it or only notifies (2, 3, 7), the service is disabled, or updates are paused. Pending counts would need an online search and are `null` |
| macOS | `/Library/Preferences/com.apple.SoftwareUpdate.plist`, overridden by an MDM profile in `/Library/Managed Preferences`; `/Library/Receipts/InstallHistory.plist` | Automatic means check, download, install macOS updates and security responses are all on. Missing keys take macOS defaults: check, download and security responses on, installing macOS updates off |
| Linux (Debian, Ubuntu) | `apt-config dump` (`APT::Periodic::Update-Package-Lists`, `Unattended-Upgrade`) and `unattended-upgrade` installed; `apt-get -s dist-upgrade` (simulation, no lock); `/var/run/reboot-required`; apt stamps; last `upgrade` in `dpkg.log` | Other distributions are `unsupported` for now |

## Device facts

Hostname, OS family, name, version and build (Windows build with update revision, macOS build, Linux kernel release), architecture, manufacturer, model, serial number and `machine_id_hash` (SHA-256 of a fixed prefix and the OS machine id: `/etc/machine-id`, `IOPlatformUUID` or `MachineGuid`).

Genroks matches an enrolling device to a computer in its inventory by the hashed machine id of an earlier agent on the same computer first, then by serial number ([backend-integration.md](backend-integration.md#enrollment)). Placeholder serials ("To be filled by O.E.M.", "Default string", all zeros) are dropped. Hostnames are never used as identity.

## Not in v1 (candidates)

Password manager presence, approved and prohibited software (against a list, never a full inventory), Secure Boot, TPM, SIP and Gatekeeper, SELinux and AppArmor, backup status, remote login exposure, local admin accounts, time sync on servers, Windows lock through sleep. Each needs a stated purpose before it is added.

## Adding a check

1. Define the value in `protocol/v1/report.schema.json` with an example.
2. Add the Go type in `internal/protocol`.
3. Write the parser in `<os>_parsers.go` with tests over real output, then the gathering in `collect_<os>.go`.
4. Add any tool to the platform allowlist.
5. Update this page, [privacy.md](privacy.md) if something new is read, the changelog and [progress.md](progress.md).
