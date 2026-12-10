# Wire protocol

The JSON Schemas in [`protocol/v1`](../protocol/v1) are the canonical definition. This page explains them. Examples in [`protocol/v1/examples`](../protocol/v1/examples) are validated against the schemas in CI, and the Genroks API is tested against the same files.

## Principles

- **Facts only.** Observations contain what was seen. Verdicts and thresholds live in Genroks.
- **Strict.** Every object has `additionalProperties: false`. Unknown fields are rejected, so nothing can leak out by accident.
- **Bounded.** Arrays and strings have maximum sizes. Payloads are small.
- **Honest.** Only `collected` observations carry a value. The schema enforces this.
- **Additive within a major version.** New optional fields and new check ids may be added in `1.x`. Removing or changing meaning requires `schema_version` `2`, and the API must accept both during migration.

## Endpoints **(proposed)**

All requests are `POST` over HTTPS with `Content-Type: application/json`. Base path `/agent/v1`.

| Endpoint | Auth | Purpose |
|---|---|---|
| `/enroll` | One-time enrollment token in the body | Register a device and its public key, receive `device_id` |
| `/report` | Signed with the device key | Submit one scan report |
| `/heartbeat` | Signed with the device key | Tiny liveness message, no results |

Schemas: [`enroll.schema.json`](../protocol/v1/enroll.schema.json) (`$defs/request`, `$defs/response`), [`report.schema.json`](../protocol/v1/report.schema.json), [`heartbeat.schema.json`](../protocol/v1/heartbeat.schema.json).

## Request signing **(proposed, see ADR 0006)**

Headers on `/report` and `/heartbeat`:

| Header | Content |
|---|---|
| `Genroks-Device` | The `device_id` |
| `Genroks-Timestamp` | Unix seconds. The server rejects requests outside a small window |
| `Genroks-Nonce` | Random, unique per request. The server rejects repeats inside the window |
| `Genroks-Signature` | Base64 ECDSA P-256 signature over `timestamp + "\n" + nonce + "\n" + method + "\n" + path + "\n" + sha256(body)` |

The server resolves the company from the device record. There is no organization field a device could set.

## Idempotency and ordering

Every report has a unique `report_id`. A retry of the same report is accepted once and acknowledged again without side effects. Reports can arrive out of order: `scan.completed_at` decides which observation is newest, not arrival time.

## Report structure

| Field | Meaning |
|---|---|
| `device` | Hostname, OS family, name, version, build, architecture. Optional: serial number, model, `machine_id_hash` (an app-specific SHA-256, the raw machine id never leaves the device) |
| `scan` | `scan_id`, `trigger` (`initial`, `scheduled`, `manual`, `retry`), `context` (`system` or `user`), start and end times |
| `observations[]` | One per check: `check_id`, `collector_version`, `collected_at`, `status`, optional `error_category`, and `value` when collected |

Observation values per check are defined in the schema (`$defs/diskEncryption`, `screenLock`, `firewall`, `endpointProtection`, `osUpdates`). Their meaning and how each is collected is in [checks.md](checks.md).

## Status values

`collected`, `unsupported`, `not_applicable`, `permission_denied`, `timeout`, `error`. Everything except `collected` means unknown. An `error` names a coarse `error_category` (`tool_missing`, `command_failed`, `parse_failed`, `unexpected`) and never contains free text, because free text could contain local data.

## Check identifiers

Wire ids are stable snake_case: `disk_encryption`, `screen_lock`, `firewall`, `endpoint_protection`, `os_updates`. Genroks maps them to its own test ids and evidence requirements. See [backend-integration.md](backend-integration.md).

## Versioning

- `schema_version` is the major version. The agent sends it in every message.
- The `collector_version` of each observation changes whenever collection logic changes, so the backend can tell a behavior change from a device change.
- Breaking a field requires a new major version and a migration period where the API accepts both.

## Testing the contract

```sh
go test ./internal/protocol   # validates examples and generated reports, and checks that invalid reports are rejected
```
