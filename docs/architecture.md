# Architecture

Status: design, partly implemented. Items marked **(proposed)** still need a decision.

## Goals and constraints

- Lightweight: near-zero idle cost, bounded CPU and memory during a scan, small payloads.
- Read-only and narrow: a handful of security facts, nothing personal.
- Simple to install and silent afterwards.
- One more evidence source in Genroks, not a new product: devices become Assets, owners come from Team, results feed the existing check pipeline and evidence.
- Honest data: unknown is never a pass, stale data is never fresh, one failed device is never averaged away.

Resource figures such as "below 30 MB" are engineering targets until measured on real devices. They are not claims.

## Components

```mermaid
flowchart TB
  subgraph Device
    SCH["OS scheduler"]
    BIN["genroks-agent binary"]
    COL["Collectors"]
    RUN["Runner: allowlisted read-only tools"]
    ST["Local state: device key, config, spool"]
    SCH --> BIN --> COL --> RUN
    BIN <--> ST
  end
  subgraph Cloud["Genroks Cloud (genroks-v2)"]
    ING["Agent endpoints: enroll, report, heartbeat"]
    PIPE["Check run pipeline"]
    ASSET["Assets and Team"]
    EVID["Evidence and Action Plan"]
    ING --> PIPE --> EVID
    ING --> ASSET
  end
  BIN -- "outbound HTTPS only" --> ING
```

| Component | Responsibility |
|---|---|
| Binary `genroks-agent` | One static executable per OS and architecture. Subcommands: `scan`, `enroll`, `heartbeat`, `run` (planned). |
| Collectors | One per check. Observe a fact, return a status and a small value. Never decide pass or fail. |
| Runner | The only way to start an external tool. Fixed names and absolute paths, minimal environment, output size cap. |
| Local state | Device private key, enrollment result, last scan reference, a small spool of unsent reports. |
| Agent endpoints (cloud) | Authenticate the device, validate strictly against the schema, store, hand to the check pipeline. |

## Execution model

ADR [0003](decisions/0003-scheduled-execution.md): the agent is **not a resident process**. The operating system starts it:

| OS | Scheduler | Context |
|---|---|---|
| Linux | systemd timer (system) and a user timer | root for system checks, signed-in user for user checks |
| macOS | launchd LaunchDaemon and LaunchAgent | root, and the signed-in user |
| Windows | Task Scheduler (SYSTEM task and a user-logon task) | SYSTEM, and the signed-in user |

Cadence **(proposed)**: one full scan per day with random jitter, a tiny heartbeat every few hours, an initial scan right after enrollment. A missed run is caught up at the next opportunity. Between runs nothing is in memory.

### Two contexts

Some facts are system-wide (disk encryption, firewall, OS updates). Others belong to the signed-in user's session (screen lock timeout, password on wake). One binary serves both with `--context=system|user`. Each context sends its own report, and the backend merges them per device. A check that needs a context that is not available reports `unsupported` or `not_applicable`, never a guess.

## Scan flow

1. Scheduler starts the binary. A lock file prevents overlapping runs.
2. Collect device facts and run each collector under a timeout (default 20 seconds). A collector that fails, hangs or panics yields an observation with a matching status, and the rest still run.
3. Build a report: `report_id` (idempotency key), device facts, observations.
4. Sign and send over HTTPS. On failure, keep it in the spool and retry later with backoff and jitter. Old spooled reports are dropped beyond a small cap.
5. Exit.

## Honest statuses

Every observation has a status. Only `collected` carries a value.

| Status | Meaning | Backend treats it as |
|---|---|---|
| `collected` | Fact observed | Evaluate against policy |
| `unsupported` | Not implemented or not determinable here | Unknown, never passed |
| `not_applicable` | The concept does not exist on this device | Excluded with reason |
| `permission_denied` | The OS refused access | Unknown, flagged as a collection gap |
| `timeout`, `error` | Collector failed | Unknown, flagged as a collection gap |

## Identity, enrollment and authentication **(proposed)**

See [protocol.md](protocol.md) and ADR [0006](decisions/0006-device-identity-and-signed-requests.md).

- An administrator creates a one-time enrollment token in Genroks (optionally tied to an employee). The server stores only its hash, ties it to one company and expires it.
- The agent generates an ECDSA P-256 key pair on the device. The private key never leaves it and is protected by the OS where possible (DPAPI on Windows, Keychain on macOS, a root-only file on Linux).
- Enrollment exchanges the token and the public key for a `device_id`. After that, every request is signed with the device key, with a timestamp and nonce for replay protection.
- The server derives the company from the device record. A device can never name another organization.
- Revocation is a flag on the device record. Credentials rotate by re-enrolling.

## Privileges

Some read-only checks need elevated rights to read protected state. The agent therefore runs system checks as root or SYSTEM and user checks as the user. It does not use setuid helpers or long-lived privileged daemons. Elevated code is the same small binary with the same allowlist. Per-check requirements are in [checks.md](checks.md).

## Updates **(proposed, undecided)**

Options are documented in [release-and-signing.md](release-and-signing.md). Whatever is chosen must verify a cryptographic signature before installing, support rollback and never accept an unsigned artifact. The heartbeat may report `latest_agent_version`, but it never triggers execution of anything.

## What the agent never does

No inbound ports, no remote shell, no script download, no arbitrary command, no plug-ins loaded from the cloud, no writes to system settings. These are enforced in code structure (runner allowlist), in the protocol (no command channel exists), and in tests.

## Relationship to Genroks

How data is consumed, matched to Assets and People, and mapped to evidence is in [backend-integration.md](backend-integration.md).
