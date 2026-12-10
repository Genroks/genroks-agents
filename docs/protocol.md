# Wire protocol (v1)

The JSON Schemas in [`protocol/v1`](../protocol/v1) are the canonical definition. Examples in [`protocol/v1/examples`](../protocol/v1/examples) are validated in CI, and the Genroks API tests against the same files.

## Principles

- **Facts only.** Observations say what was seen. Verdicts live in Genroks.
- **Closed.** Every object has `additionalProperties: false`, so nothing leaves a device by accident.
- **Bounded.** Arrays and strings have maximum sizes.
- **Honest.** Only `collected` observations carry a value, and they carry no `reason`.
- **Additive within v1.** New optional fields and new check ids may be added. Removing a field or changing its meaning needs `schema_version` 2, and the API accepts both during the move.

## Endpoints

All `POST`, `Content-Type: application/json`, relative to the server base URL.

| Path | Auth | Request | Response |
|---|---|---|---|
| `/agent/v1/enroll` | one-time token in the body | `enroll.schema.json` `request` | `device_id`, `server_time`, intervals |
| `/agent/v1/report` | signed | `report.schema.json` `request` | `report_id`, `duplicate`, `server_time` |
| `/agent/v1/heartbeat` | signed | `heartbeat.schema.json` `request` | `server_time`, optional `latest_agent_version` |
| `/agent/v1/unenroll` | signed | `unenroll.schema.json` `request` | `server_time` |

Errors use `common.schema.json` `errorResponse`: `{"error": {"code", "message"}, "server_time"}`.

| HTTP | `code` | Agent behavior |
|---|---|---|
| 400 | `invalid_request` | Drops that report (it can never succeed) and logs |
| 401 | `unauthorized` | Keeps the report, retries next run |
| 401 | `clock_skew` | Adopts `server_time`, retries once |
| 401 | `token_invalid` | Enrollment fails: unknown, expired or used token (deliberately one code) |
| 403 | `device_revoked` | Stops sending and stays idle |
| 429 | `rate_limited` | Retries next run |
| 5xx | `server_error` | Retries next run |

## Request signing

ADR [0006](decisions/0006-device-identity-and-signed-requests.md).

| Header | Value |
|---|---|
| `Genroks-Device` | the `device_id` |
| `Genroks-Timestamp` | unix seconds; accepted within ±300 seconds of server time |
| `Genroks-Nonce` | 16 random bytes, base64url without padding; accepted once per device within the window |
| `Genroks-Signature` | base64 (standard, padded) ASN.1 DER ECDSA P-256 signature over SHA-256 of the canonical string |

Canonical string: seven lines joined with `\n`, no trailing newline.

```text
GENROKS-AGENT-SIG-V1
POST
/agent/v1/report
1765370000
AAECAwQFBgcICQoLDA0ODw
dev_example0001
<lowercase hex SHA-256 of the raw body bytes>
```

The path is the **logical** endpoint path above, not the full URL, so a reverse proxy that adds or removes a prefix does not break verification. The server must hash the raw body bytes it received, before any JSON parsing.

Test vector: [`signature.vector.json`](../protocol/v1/examples/signature.vector.json) (public key, inputs, canonical string, signature).

## Enrollment

The token (`gae_` plus 32 to 128 characters of `[A-Za-z0-9_-]`) is single use. The server stores its hash, ties it to one company (and optionally an employee), expires it, and marks it used in the same transaction that creates the device. The agent stores its key only after enrollment succeeds.

## Reports

| Field | Meaning |
|---|---|
| `report_id` | Unique per report. Retries resend the identical bytes. The server accepts a `report_id` once and answers `duplicate: true` afterwards |
| `device_id` | Must equal the signing device |
| `device` | Hostname, OS (`family`, `name`, `version`, `build`, `arch`), optional `manufacturer`, `model`, `serial_number`, `machine_id_hash` |
| `scan` | `scan_id`, `trigger` (`initial`, `scheduled`, `manual`), `started_at`, `completed_at` |
| `observations` | One per check, always all five |

Reports can arrive late or out of order (the outbox). `scan.completed_at` decides which is newest, not arrival time.

## Observations

| Field | Notes |
|---|---|
| `check_id` | `disk_encryption`, `screen_lock`, `firewall`, `endpoint_protection`, `os_updates` |
| `collector_version` | Digits only. Changes when collection logic changes |
| `collected_at` | When this observation was made |
| `status` | `collected`, `unsupported`, `unavailable`, `not_applicable`, `permission_denied`, `timeout`, `error` |
| `reason` | Required for `error` (`tool_missing`, `command_failed`, `parse_failed`, `unexpected`) and `unavailable` (`no_user_session`). Optional for `unsupported` (`platform`, `configuration`). Absent otherwise |
| `value` | Present only when `collected`. Shapes per check in `report.schema.json` and explained in [checks.md](checks.md) |

## Versioning

`schema_version` is the protocol major version. The agent version (`agent.version`) and each `collector_version` are separate, so Genroks can tell a behavior change from a device change.

## Testing the contract

```sh
go test ./internal/protocol   # examples, generated reports, rejected mutations, signature vector
```
