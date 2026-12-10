# Installation

Status: **planned**. Nothing here is implemented yet. This page describes the intended experience so the installers can be built to match.

## Goals

- An employee installs once, in a couple of minutes, with no technical knowledge, and then forgets about it.
- An administrator can roll it out to many devices silently.
- Uninstalling is just as easy and leaves nothing behind.

## Paths

### 1. Employee, guided (primary)

1. An administrator opens Genroks, selects the employee and chooses "Add device". Genroks creates a one-time enrollment link that expires soon.
2. The employee opens the link, which detects the operating system and offers the right download.
3. The employee runs the installer. It asks for administrator approval once (required to register the scheduled task and read protected settings).
4. The installer enrolls the device automatically using the one-time token, runs the first scan and finishes. No window stays open and there is nothing to launch.
5. The device appears in Genroks under the employee, and the administrator sees the first results.

### 2. Script install

A single command that downloads, verifies the checksum and signature, installs and enrolls. The token is passed as an argument. Useful for Linux and for developers.

```sh
# illustrative, not final
curl -fsSL https://<download-host>/install.sh | sudo sh -s -- --token gae_...
```

### 3. Silent deployment by an administrator

Packages with the token as a parameter, for management tools the company already uses.

| OS | Package | Tooling |
|---|---|---|
| Windows | MSI | Intune, Group Policy, other MDM |
| macOS | signed and notarized pkg | Jamf, Kandji, Intune, other MDM |
| Linux | deb and rpm | apt and dnf, Ansible, cloud-init |

A device enrolled this way is linked to an employee afterwards in Genroks (or by a mapping supplied by the administrator).

## What the installer does

1. Places the single binary in the standard program location.
2. Creates the scheduled jobs (systemd timers, launchd jobs, Task Scheduler tasks) for the system and user contexts.
3. Enrolls with the one-time token: generates the device key and registers the public key.
4. Runs the initial scan.

It does not install a tray icon, a window, a browser extension or a background service that stays in memory.

## Uninstall

An uninstaller or package removal deletes the binary, the scheduled jobs and the local state (keys, configuration, spool). An administrator should also revoke the device in Genroks so its credential is invalid. Exact commands per OS will be listed here when the packages exist.

## Requirements (planned)

Windows 10 and 11, macOS (current and previous release), Ubuntu LTS and Debian stable on x86-64 and ARM64. Outbound HTTPS only. A proxy configuration option is needed for corporate networks and is tracked in [progress.md](progress.md).

## Signing and warnings

Whether installers show an "unknown publisher" warning depends on code signing. See [release-and-signing.md](release-and-signing.md).
