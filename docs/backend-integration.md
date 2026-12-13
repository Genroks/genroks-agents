# How Genroks uses the agent's data

What the Genroks server (the genroks-v2 repository) does with enrollments and reports. The wire format is in [protocol.md](protocol.md); this page is about meaning.

Design rule: no separate evidence store. An enrolled computer is an **asset**, its owner is an asset assignment to a **person**, and Genroks' reading of the newest scan is the asset's endpoint security record, which the ISO 27001 A.8.1 evidence check already evaluates for every laptop and desktop.

## Server components

| Part | Purpose |
|---|---|
| `protocol/v1` copy | The canonical schemas, examples and signature vector, copied by `apps/api/scripts/sync-agent-protocol.mjs`. A test fails when the copy and this repository drift apart. |
| Agent API (`/agent/v1/...`) | Enroll, report, heartbeat, unenroll, plus install scripts and downloads. No user session: a one-time token, then the device's signature. |
| Signature guard | Verifies the signature over the exact request bytes, the clock window (5 minutes) and the nonce (never seen before), and that the device is active. The company always comes from the device record. |
| Admin API | Overview for the Endpoint agents page, one agent with its recent checks, approve exceptions, create an install command (company administrators) and follow whether it was used, cancel unused commands, revoke an agent. |
| Policy | Turns facts into the asset's settings (below). Pure and tested. |

Data (four tables): enrollment tokens (only a hash), devices (public key, status, device facts, latest observations), reports (every accepted report with the SHA-256 of its exact bytes, for provenance), nonces (kept 10 minutes).

## Enrollment

1. An administrator creates an install command, optionally naming the employee who uses the computer or the asset it is for. The token is valid once, for 7 days; Genroks stores only its hash.
2. The agent enrolls with the token and its public key. In one transaction Genroks claims the token, finds or creates the asset and creates the device:
   - the asset the install command was created for;
   - otherwise an earlier agent on the same computer (same hashed machine id): its asset, the earlier agent is replaced;
   - otherwise a computer in the inventory with the same serial number: that asset;
   - otherwise a new asset in "Laptops & Desktops", named after the hostname, marked as added by the agent.
3. The named employee becomes the owner when the asset has none.
4. The enrollment is written to the audit log.

## Reports

- Validated against the schema; `device_id` must be the signing device.
- Stored once per `report_id`. The same bytes again count as a duplicate (a retry); different bytes with the same `report_id` are refused.
- A scan that finished in the future (wrong clock) is treated as finished now.
- Only the newest scan updates the device and the asset. Reports from the outbox can arrive late or out of order.

## From facts to settings

| Setting (asset) | In place when | Not in place when |
|---|---|---|
| Disk encryption | system volume encrypted and protection on | not encrypted, partly encrypted, or protection suspended |
| Automatic screen lock | locks by itself, asks for a password, idle time plus grace at most 15 minutes | never locks, no password, or locks later |
| Firewall | enabled (all profiles on Windows) | disabled |
| Malware protection | at least one product not reported as stopped or without real-time protection, with signatures at most 7 days old | no product, none active, or signatures out of date |
| Automatic OS updates | automatic updates on | off, notify only, paused, or service disabled |

Anything the agent could not observe (nobody signed in, no rights, timeout, not supported) leaves the setting **unknown**, which the A.8.1 check counts as an issue, never as in place. The reason is shown next to the setting.

The thresholds are Genroks defaults for now; company-specific values are an open question ([progress.md](progress.md)).

## Exceptions and edits

- While an agent reports for a computer, people cannot overwrite its settings; they can approve an **exception** with a reason for a setting that is not in place (Endpoint agents page, the computer's panel). Genroks records who approved it and when, and writes it to the audit log. The exception stays across scans until the setting is in place.
- A record from the agent counts for 7 days (a hand-entered record: about 6 months). After that the computer shows "no agent report in the last 7 days".
- Without an active agent (revoked, uninstalled) the record can be edited by hand again.

## The Endpoint agents page

A page of its own in Genroks (next to Assets) shows every computer with an agent: how many report, meet A.8.1 or need attention, each of the five settings across all computers, and per computer the facts, Genroks' reading, exceptions, A.8.1 status and its recent checks. It also lists laptops and desktops in Assets that have no agent yet (with an install command for exactly that asset) and install commands nobody used yet (which can be cancelled). The install dialog waits for the computer to connect and shows its first check. A "How it works" tab explains what the agent reads and never reads, and offers a note for employees.

## Revoke, uninstall, offline

- **Revoke** (administrators, in the asset): the device is refused from then on; the agent learns it at its next contact and stays idle.
- **Uninstall** on the computer: the agent tells Genroks, the device is marked removed. History and asset stay.
- **Offline**: no contact for 3 days shows the agent as offline. Laptops are often off on weekends, so this is a hint, not an issue in itself; the 7 day limit above is what matters for A.8.1.

## Configuration (API)

| Variable | Purpose |
|---|---|
| `AGENT_PUBLIC_API_URL` | Address of the API as computers reach it (defaults to `API_BASE_URL`). An http address adds `--allow-insecure-http` to install commands, for test networks. |
| `AGENT_DIST_DIR` | Release files (`make dist` output) served directly, for local testing. |
| `AGENT_DOWNLOAD_BASE_URL` | Where to redirect release files that are not in `AGENT_DIST_DIR`. Production: `https://github.com/Genroks/genroks-agents/releases/latest/download` (new installs always get the newest release), or `.../releases/download/vX.Y.Z` to pin one. |
| `AGENT_LATEST_VERSION` | Newest version reported to agents (informational), else `VERSION` in `AGENT_DIST_DIR`. |

## Not done yet

Company-specific thresholds, a device overview beyond the asset list, notifications when an agent goes silent, report retention, macOS and Windows specific settings (Gatekeeper, Secure Boot) and the candidate checks in [checks.md](checks.md#not-in-v1-candidates). See [progress.md](progress.md).
