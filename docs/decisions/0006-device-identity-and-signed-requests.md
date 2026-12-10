# 0006: Device keys and signed requests

Status: Accepted (2026-12-10)

## Context

Every report must be attributable to one device in one company, without shipping an organization-wide secret in an installer, and must be protected against tampering, replay and cross-tenant submission.

## Decision

1. **Enrollment token.** Genroks issues a one-time token (`gae_` plus random characters), tied to one company and optionally one employee, with an expiry. The server stores only its hash. The token is used once, by `POST /agent/v1/enroll`, the only unsigned call.
2. **Device key.** The agent generates an ECDSA P-256 key pair on the device and sends only the public key at enrollment. The private key stays in the agent's state directory (root only on Linux and macOS, SYSTEM and Administrators only on Windows).
3. **Signed requests.** Every later call carries four headers: `Genroks-Device`, `Genroks-Timestamp` (unix seconds), `Genroks-Nonce` (16 random bytes, base64url) and `Genroks-Signature`. The signature is ECDSA P-256 over SHA-256, ASN.1 DER, base64, of the canonical string defined in [protocol.md](../protocol.md). It covers the method, the logical path, the timestamp, the nonce, the device id and the SHA-256 of the exact body.
4. **Server checks.** Look up the device, refuse revoked devices, verify the signature, accept timestamps within 300 seconds and each nonce once, then derive the company from the device record. A report's `device_id` must match the signer.
5. **Clock skew.** A `clock_skew` error includes `server_time`, and the agent adopts the offset and retries once.
6. **Revocation and rotation.** Revocation is a flag on the device record; the agent then stays idle. Rotation is a new enrollment with a new token (`install --reenroll`).

A shared test vector (`protocol/v1/examples/signature.vector.json`) is verified by both the agent and the Genroks API, so the two implementations cannot drift apart.

## Alternatives

- **Mutual TLS with device certificates.** Strong, but needs an internal CA and certificate lifecycle, and breaks behind TLS-inspecting proxies, which are common in companies.
- **Long-lived bearer token.** Simple, but a stolen token can be replayed and proves nothing about key possession.

## Consequences

- Works behind corporate proxies and reverse proxies (the signature covers a logical path, not the full URL).
- On Windows the key is protected by the directory ACL. Also wrapping it with DPAPI is planned hardening.
