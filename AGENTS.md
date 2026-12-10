# Notes for AI coding assistants and new contributors

This is the Genroks endpoint agent. Read this before changing anything.

## What this is

A lightweight, read-only collector that runs on employee computers (Windows, macOS, Linux), observes a small set of security settings and reports them to Genroks. Genroks evaluates the facts. The agent is part of the Genroks v4 "Living Compliance" direction, as the device collector. It is not a new compliance module, not an EDR, not an MDM and not an employee monitoring tool.

## Hard rules

1. **Read-only.** Never change encryption, firewall, antivirus, accounts, updates, software or any setting.
2. **No remote command execution.** No generic shell, no downloading or running scripts, no plug-in loading from the cloud. External tools are called only through `internal/runner` with a fixed allowlist of absolute paths.
3. **No inbound ports.** The agent only makes outbound HTTPS requests.
4. **Unknown is not a pass.** Only `collected` observations carry a value. Never report a guess. `scan.runOne` enforces this and the schema rejects violations.
5. **Facts, not verdicts.** Do not put thresholds, framework logic or pass or fail in the agent.
6. **Collect the minimum.** Never collect passwords, recovery keys, private keys, file contents, messages, browser history, screenshots, keystrokes or full software inventories. Do not add a field to the protocol without a stated compliance purpose in [docs/checks.md](docs/checks.md) and a privacy note in [docs/privacy.md](docs/privacy.md).
7. **Public-safe repository.** No customer names, internal strategy, secrets or private URLs anywhere. Internal planning lives in the private genroks-v2 repository.
8. **No copied code.** Do not copy from AGPL or otherwise incompatible projects (for example `compai`). Re-implement from public documentation.
9. **House style.** No em dashes in documentation or user-facing text. Use commas, colons or new sentences. Do not describe Genroks as a certification platform: auditors certify.

## Where things are

| Path | Purpose |
|---|---|
| `protocol/v1/` | Canonical JSON Schemas and examples. Change these first. |
| `internal/protocol/` | Go types mirroring the schemas, plus schema tests |
| `internal/collector/` | One collector per check, per OS (build tags by file suffix) |
| `internal/runner/` | The only way to run an external tool |
| `internal/scan/` | Runs collectors with timeouts, builds the report |
| `internal/device/` | Device identity and OS facts |
| `cmd/genroks-agent/` | CLI entry point |
| `docs/` | Architecture, decisions, protocol, checks, privacy, install, release, progress |
| `packaging/` | Per-OS service and installer definitions (planned) |

## Working agreement

- Run `make check` before finishing. Cross build with `make cross` when touching OS-specific code.
- Keep [docs/progress.md](docs/progress.md) current: tick items, add open questions, record decisions as ADRs in `docs/decisions/`.
- Tests use real captured tool output as fixtures, never network or the real machine state.
- The Go toolchain on the author's machine lives in `~/sdk/go`. Add `~/sdk/go/bin` to PATH if `go` is not found.
