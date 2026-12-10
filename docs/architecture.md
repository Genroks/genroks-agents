# Architecture

## Goals

- **Lightweight.** Nothing in memory between runs; a scan takes seconds; payloads are a few kilobytes.
- **Read-only and narrow.** Five security facts and basic device identity. Nothing personal.
- **Easy to install, silent afterwards.** One command, no window, no tray icon.
- **One more evidence source in Genroks**, not a new product: devices appear in Assets, owners come from Team, results feed the existing evidence.
- **Honest data.** Unknown is never a pass, stale is never fresh, one failing device is never averaged away (the last two are the server's job, see [backend-integration.md](backend-integration.md)).

Resource numbers are engineering targets until measured on real devices ([testing.md](testing.md)).

## Components

```mermaid
flowchart TB
  subgraph Device["Computer"]
    SCH["OS scheduler: systemd timer, launchd, Task Scheduler"]
    RUN["genroks-agent run (root or SYSTEM)"]
    SES["session: who is signed in"]
    COL["collectors: one per check"]
    TOOLS["runner: allowlisted read-only tools"]
    ST["state dir: config, device key, state, outbox"]
    SCH --> RUN --> COL --> TOOLS
    COL --> SES
    RUN <--> ST
  end
  subgraph Cloud["Genroks"]
    API["/agent/v1: enroll, report, heartbeat, unenroll"]
    ASSET["Assets and Team"]
    EVID["Evidence and Action Plan"]
    API --> ASSET
    API --> EVID
  end
  RUN -- "outbound HTTPS, signed" --> API
```

| Package | Responsibility |
|---|---|
| `cmd/genroks-agent` | Commands: `scan`, `install`, `run`, `status`, `uninstall`, `version` |
| `internal/agent` | Enrollment, the hourly run, outbox, heartbeat, unenroll |
| `internal/collector` | One collector per check and OS. Parsers are OS-agnostic and tested everywhere |
| `internal/session` | The user signed in at the screen |
| `internal/device` | Hostname, OS, manufacturer, model, serial, hashed machine id |
| `internal/runner` | The only way to start an external tool |
| `internal/scan` | Runs collectors one by one with a timeout and panic safety |
| `internal/client` | HTTPS client with request signing |
| `internal/identity` | Device key, signatures, nonces |
| `internal/state` | Standard paths, configuration, run state, outbox, lock |
| `internal/install` | Copies the program and registers the OS scheduler |
| `internal/protocol` | Wire types and signing rules mirroring `protocol/v1` |

## Execution model

ADR [0003](decisions/0003-scheduled-execution.md). The OS starts `genroks-agent run` hourly and about five minutes after boot. Each run:

1. Takes an exclusive lock (a second run exits immediately).
2. Stops if the device is not enrolled or was revoked.
3. Sends waiting reports from the outbox, oldest first, and stops at the first network problem.
4. Scans if a scan is due (interval from Genroks, default 24 hours, plus up to 1 hour of jitter). A due scan waits for a signed-in user for at most 12 hours so the screen lock can be read.
5. Sends a heartbeat when it has not talked to Genroks within the heartbeat interval (default 4 hours).
6. Saves its state and exits.

| OS | Scheduler | Runs as |
|---|---|---|
| Linux | `genroks-agent.timer` (hourly, `Persistent=true`) and a sandboxed oneshot service | root |
| macOS | LaunchDaemon `com.genroks.agent` (`StartInterval` 3600, `RunAtLoad`) | root |
| Windows | Task `\Genroks\Genroks Agent` (boot plus hourly, on battery too, at most 10 minutes) | SYSTEM |

## Reading the signed-in user's settings

ADR [0007](decisions/0007-single-privileged-run.md). There is one privileged run. It finds the person at the screen (logind on Linux, the owner of `/dev/console` on macOS, the console session's token on Windows) and reads their settings directly. Nobody signed in means `unavailable` with reason `no_user_session`.

## Honest statuses

| Status | Meaning | Genroks treats it as |
|---|---|---|
| `collected` | Fact observed | Evaluate against policy |
| `unsupported` | Not determinable on this platform (`platform`) or setup (`configuration`) | Unknown, never passed |
| `unavailable` | Not determinable right now (`no_user_session`) | Unknown, usually resolved by the next scan |
| `not_applicable` | The concept does not exist on this device | Excluded, with the reason shown |
| `permission_denied` | The OS refused access | Unknown, a collection gap |
| `timeout`, `error` | The collector failed (`tool_missing`, `command_failed`, `parse_failed`, `unexpected`) | Unknown, a collection gap |

Every check appears in every report, even when it is not implemented on that OS, so a missing check can never look like a passing one.

## Identity and authentication

ADR [0006](decisions/0006-device-identity-and-signed-requests.md). A one-time enrollment token plus a device key generated on the device. Every later request is signed. Details: [protocol.md](protocol.md).

## On-device files

| OS | Program | State (config, key, state, outbox) | Log |
|---|---|---|---|
| Linux | `/usr/local/bin/genroks-agent` | `/var/lib/genroks-agent` (0700 root) | `/var/lib/genroks-agent/logs/agent.log` |
| macOS | `/usr/local/bin/genroks-agent` | `/Library/Application Support/Genroks/Agent` (0700 root) | `/Library/Logs/Genroks/agent.log` |
| Windows | `C:\Program Files\Genroks\Agent\genroks-agent.exe` | `C:\ProgramData\Genroks\Agent` (SYSTEM and Administrators only) | `C:\ProgramData\Genroks\Agent\logs\agent.log` |

Writes are atomic (temp file, sync, rename). The outbox keeps at most 10 reports. Logs rotate at 1 MB and never contain report values, keys or tokens.

## Security boundaries

- **No inbound ports, no command channel.** The server can only answer requests. Answers can tune the scan interval within fixed bounds, nothing else.
- **Allowlisted tools.** Collectors start tools only through `internal/runner`: fixed names, absolute paths, a minimal environment (`LC_ALL=C`), 1 MB output cap, process group killed on timeout. On Linux and macOS a tool and its directory must be owned by root and not writable by others.
- **No localized parsing on Windows.** CIM, COM and the registry, printed as JSON by fixed scripts.
- **Sandboxed on Linux.** The systemd service uses `ProtectSystem`, `ProtectHome=read-only`, `NoNewPrivileges` and related settings.
- **No redirects, TLS 1.2 or newer, 64 KB response cap.**

## Updates

Undecided (see [release-and-signing.md](release-and-signing.md)). Today an update is the same install command again: it replaces the program and keeps the enrollment. The heartbeat answer may name the latest version, which is only logged.
