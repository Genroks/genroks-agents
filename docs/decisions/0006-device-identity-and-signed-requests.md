# 0006: Device identity and signed requests

Status: **Proposed** (needs sign-off before the enrollment code is written)

## Context

Every report must be attributable to one device in one organization, without shipping an organization-wide secret in an installer, and be protected against replay and cross-tenant submission.

## Decision (proposed)

1. **Enrollment token.** One-time, short-lived, tied to one company (and optionally one employee) by the server. Only its hash is stored. Prefix `gae_`.
2. **Device key pair.** ECDSA P-256, generated on the device. The private key never leaves it. Stored with OS protection where available (DPAPI, Keychain), otherwise a root-only file.
3. **Signed requests.** After enrollment, every request carries a timestamp, a nonce and a signature over the body hash. The server looks up the device by `device_id`, verifies the signature against the registered public key, rejects stale timestamps and repeated nonces, and derives the company from the device record.
4. **Revocation and rotation.** Revocation is a flag on the device. Rotation is re-enrollment.

## Alternatives

- **Mutual TLS with per-device certificates.** Strong, but needs an internal CA, certificate lifecycle and works poorly behind TLS-inspecting proxies.
- **Long-lived bearer token per device.** Simple, but a stolen token is replayable and there is no proof of key possession.
- **Short-lived JWT issued after a signed challenge.** A good middle ground if per-request signing proves awkward for the API stack.

## Consequences

- Request signing must be implemented identically in Go (agent) and TypeScript (API), and tested with shared vectors in `protocol/v1/examples`.
- Behind corporate proxies, signing the body works where mutual TLS may not.
- Final choice is the CTO's. See the open question in [progress.md](../progress.md).
