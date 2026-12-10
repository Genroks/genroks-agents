# Changelog

All notable changes to the agent and the protocol are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic versioning.
The protocol has its own major version (`schema_version`), documented in [docs/protocol.md](docs/protocol.md).

## [Unreleased]

### Added
- Repository foundation: license, documentation, decision records.
- Protocol v1 JSON Schemas for scan reports, enrollment and heartbeat, with validated examples.
- Collector framework with per-check timeouts and honest "unknown" statuses.
- Linux `disk_encryption` collector (LUKS and dm-crypt on the root volume).
- `genroks-agent scan` prints a report locally without sending anything.
