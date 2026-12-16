# Notes for AI coding assistants and new contributors

This is the Genroks endpoint agent. Read this before changing anything.

## What this is

A lightweight, read-only collector for Windows, macOS and Linux. It observes a few security settings, reports them to Genroks, and Genroks evaluates them. In the Genroks "Living Compliance" direction it is the device collector: it replaces self-attestation with observed facts. It is not a compliance module, not an EDR, not an MDM and not an employee monitoring tool.

## Hard rules

1. **Read-only.** Never change encryption, firewall, antivirus, accounts, updates, software or any other setting.
2. **No remote command execution.** No shell, no downloaded scripts, no plug-ins. The protocol has no command channel. External tools run only through `internal/runner` with fixed allowlists of absolute paths. The installer has its own short allowlist (`internal/install`).
3. **No inbound ports.** Outbound HTTPS only, never following redirects.
4. **Unknown is not a pass.** Only `collected` observations carry a value. When in doubt, report `unsupported`, `unavailable`, `permission_denied`, `timeout` or `error`. Never guess. `scan.runOne` and the schema enforce it.
5. **Facts, not verdicts.** No thresholds, framework logic or pass/fail in the agent.
6. **Collect the minimum.** Never passwords, keys, file contents, messages, browsing, screenshots, keystrokes, usernames or full software or process lists. A new protocol field needs a stated purpose in [docs/checks.md](docs/checks.md) and a note in [docs/privacy.md](docs/privacy.md).
7. **Public-safe.** No customer names, internal strategy, secrets or private URLs anywhere, including tests and commit messages.
8. **No copied code** from AGPL or other incompatible projects. Re-implement from public documentation.
9. **No localized text parsing on Windows.** Use CIM, COM or the registry and print JSON. Many customers run German or other non-English Windows.
10. **House style.** No em dashes. Do not describe Genroks as a certification platform: auditors certify.

## Where things are

| Path | Purpose |
|---|---|
| `protocol/v1/` | Canonical JSON Schemas, examples and the signature test vector. Change these first. |
| `internal/protocol/` | Go types, signing rules, schema and vector tests |
| `internal/collector/` | Checks. `collect_<os>.go` gathers (thin, build tags). `*_parsers.go` interprets (no build tags, tested everywhere) |
| `internal/session/` | Who is signed in at the screen (user settings are read for that person) |
| `internal/device/` | Device identity and OS facts |
| `internal/runner/` | The only way to run an external tool |
| `internal/scan/` | Runs collectors with timeouts and panic safety |
| `internal/agent/` | Enrollment, the hourly run, outbox, heartbeat, unenroll |
| `internal/client/` | Signed HTTPS client |
| `internal/state/` | Paths, config, key, state, outbox, lock |
| `internal/install/` | Copy the program, register systemd / launchd / Task Scheduler |
| `packaging/` | `install.sh` and `install.ps1` bootstrap scripts, their signature tests (`packaging/test`) |
| `docs/` | Architecture, decisions, protocol, checks, privacy, install, testing, progress |

## Working agreement

- `make check` before finishing (format, vet on all three OS, tests, install script signature test). `make release` when touching packaging or the release workflow.
- The release key pinned in `install.sh` and `install.ps1` changes only through the key ceremony in [docs/release-and-signing.md](docs/release-and-signing.md). Signing secrets live in GitHub, never in the repository.
- Keep [docs/progress.md](docs/progress.md) current. Record decisions as ADRs in `docs/decisions/`.
- Parser tests use real tool output, never the network or the real machine.
- Go lives in `~/sdk/go` on the original author's machine. Add `~/sdk/go/bin` to PATH if `go` is missing.
