# Changelog

Notable changes to the agent and the protocol. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The agent uses semantic versioning. The protocol has its own major version (`schema_version`), see [docs/protocol.md](docs/protocol.md).

## [Unreleased]

### Added
- Release pipeline ready for signing (ADR 0009). Every release now includes a CycloneDX SBOM (`genroks-agent.cdx.json`, listed in `SHA256SUMS`) and GitHub build provenance attestations. Jobs for macOS signing and notarization, Windows signing and a signature of `SHA256SUMS` (`SHA256SUMS.sig`) run when their secrets are set and skip with a notice otherwise, so releases stay unsigned until the certificates and the release key exist.
- `make release` builds the unsigned release locally (dist plus SBOM), `make sums` and `make sbom` build parts of it, and `make check` also runs the signature test of the install scripts.
- Signature test vectors for the install scripts, run with OpenSSL and LibreSSL and with Windows PowerShell 5.1 and PowerShell 7 in CI.

### Changed
- The release workflow is split into jobs with least-privilege permissions, pins every action to a commit SHA, checks the tag format and builds without the Go cache.

### Security
- `install.sh` and `install.ps1` check the signature of `SHA256SUMS` against a pinned release key when a key is pinned and the release is signed, and refuse a signature that does not verify. Unsigned releases install as before, with a notice that only the checksum was checked. No key is pinned yet.

## [0.1.0] - 2026-12-13

First release, for internal testing by Genroks staff. Builds are not code signed yet ([docs/release-and-signing.md](docs/release-and-signing.md)).

### Added
- Collectors for disk encryption, screen lock, firewall, antivirus or EDR and OS updates on Windows, macOS and Linux.
- Device facts on all three operating systems: OS name, version and build, manufacturer, model, serial number (placeholders dropped) and a hashed machine id.
- Enrollment with one-time tokens and a device key generated on the device, and signed requests (ADR 0006).
- `run`: the hourly pass started by the OS scheduler. Sends waiting reports, scans when due (preferring a signed-in user, at most 12 hours of waiting), sends a heartbeat when quiet, and stays idle when revoked.
- `install`, `uninstall` and `status` commands. The installer registers a hardened systemd timer, a launchd daemon or a Task Scheduler task.
- `install.sh` and `install.ps1` bootstrap scripts that verify SHA-256 checksums.
- `make dist` and a release workflow that publish binaries, scripts, `VERSION` and `SHA256SUMS`.
- Shared signature test vector used by the agent and the Genroks API.
- End-to-end test (`go test -tags e2e`) against a running Genroks API, also used by the contract test in the Genroks repository.
- Documentation: installation, testing plan for real computers, server-side use of the data, releases and signing, development, progress.
- Readable terminal output: `install`, `status` and `uninstall` show each step with color and symbols on a terminal (plain text otherwise, `NO_COLOR` respected), and `install` ends with the five settings Genroks received.
- `scan --summary`: what the agent reports for this computer, in plain words, so anyone can check it.
- The install scripts show the same banner and a "Downloaded and verified" step; `install --no-banner` avoids a second banner.

### Changed
- Protocol v1 reworked before any release: shared `common.schema.json`, `reason` replaces `error_category`, new `unavailable` status, no `sent_at` and no scan `context`, an unenroll message, and richer values (screen lock mechanism, product built-in flag and signature currency, pending update counts, last installed update).
- One privileged run reads the signed-in user's settings directly, instead of a second agent in the user's session (ADR 0007).
- The OS starts the agent hourly and the agent decides what is due (ADR 0003, revised).

### Security
- The runner refuses tools that a non-root user could replace, runs them with a minimal environment and kills the whole process group on timeout.
- The state directory is readable only by root, or by SYSTEM and Administrators on Windows.
- `install.sh` keeps the protocol restriction across redirects (`--proto-redir`), so a redirect cannot downgrade a download to http.

### Fixed
- `install.ps1` reads `SHA256SUMS` from a downloaded file, so the checksum check also works when a release host serves it as binary.
