# 0008: Install through a bootstrap script and the agent's own installer

Status: Accepted (2026-12-10)

## Context

Installing must be easy enough to send to an employee, work the same way on three operating systems, and be testable before code signing and native packages exist.

## Decision

1. Genroks shows a one-line command with a one-time token: `curl ... | sudo sh` on macOS and Linux, a PowerShell one-liner on Windows.
2. The bootstrap script (`packaging/install.sh`, `packaging/install.ps1`) only detects the platform, downloads the matching program and `SHA256SUMS` from the Genroks server, verifies the checksum and runs `genroks-agent install`.
3. The agent installs itself: it enrolls, copies itself to the standard location, registers the OS scheduler and runs the first check. Uninstall is `genroks-agent uninstall`.

Native packages (MSI, notarized pkg, deb and rpm) come later for administrators who deploy through management tools. They will call the same `install` code.

## Consequences

- All OS-specific installation logic is Go code with tests, not three scripts.
- The checksum comes from the same server as the program, so it protects against corrupted downloads, not against a compromised server. Code signing (see [release-and-signing.md](../release-and-signing.md)) closes that gap before general availability.
- Scripted installs avoid the macOS quarantine prompt for unsigned builds, which makes testing possible now.
