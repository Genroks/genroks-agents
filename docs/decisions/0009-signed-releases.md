# 0009: Signed releases: a release key for SHA256SUMS, platform code signing for the programs

Status: Accepted (2026-12-16)

## Context

Releases are built by GitHub Actions and published as a GitHub release. The install scripts check each program against `SHA256SUMS` from the same place (ADR 0008), which protects against damaged downloads, not against changed files. Before customer use a release needs a signature over the checksums that the install scripts can check on a stock Windows, macOS or Linux computer, macOS code signing with notarization, Windows Authenticode signing, a software bill of materials and build provenance.

No Apple Developer ID and no Windows code signing certificate exist yet (16 December 2026). The pipeline must therefore be complete, but run unsigned for development until they do.

## Decision

1. **Release key.** A dedicated ECDSA P-256 key signs `SHA256SUMS` in the release workflow (`openssl dgst -sha256 -sign`). The signature is published next to it as `SHA256SUMS.sig` (ASN.1 DER). The public key (base64 of the DER SubjectPublicKeyInfo) is pinned in `install.sh` and `install.ps1` and published in [release-and-signing.md](../release-and-signing.md).
2. **Verification with what the computer has.** `install.sh` uses `openssl` (OpenSSL on Linux, LibreSSL on macOS). `install.ps1` uses the .NET `ECDsa` class (.NET Framework 4.7 or later). The scripts contain no cryptography of their own; they only convert formats (PEM wrapping, DER to the 64-byte form .NET expects). Shared test vectors made with openssl keep both checks identical, including malformed signatures.
3. **Install behavior.** With a pinned key, a published signature must verify, otherwise the install stops. A release without a signature (HTTP 404) installs with the checksum check only and a visible notice. Any other answer stops the install. With no pinned key (today) the scripts behave as before, plus the notice.
4. **Key custody.** A maintainer generates the key on a trusted computer. The private key exists only as the GitHub secret `SUMS_SIGNING_KEY` in the `release` environment (deployments limited to tags `v*`) and as one encrypted offline backup, never in the repository. Before publishing, the release workflow checks each new signature with the key pinned in `install.sh`, so a mismatched secret cannot ship a release that every install refuses.
5. **Rotation.** A new key pair replaces the secret and the pinned key in one release; earlier public keys stay listed for earlier releases. After a suspected compromise: delete the secret, rotate, publish a new release.
6. **Programs.** macOS: Developer ID Application certificate, hardened runtime, secure timestamp, notarization with an App Store Connect API key (`notarytool`). Windows: Authenticode with SHA-256 and an RFC 3161 timestamp. A signing job runs only when its secrets exist and otherwise skips with a notice; a partial set of secrets fails the release.
7. **Supply chain.** Each release has a CycloneDX SBOM (`cyclonedx-gomod`, pinned), listed in `SHA256SUMS`, and GitHub artifact attestations (Sigstore, keyless) for every release file and for the unsigned build.

## Alternatives

- **minisign or signify (Ed25519).** A small, well specified format, but Windows PowerShell has no Ed25519 verifier and the LibreSSL that macOS ships (3.3) has none either. Implementing Ed25519 (and BLAKE2b for minisign's default mode) in PowerShell and POSIX sh would mean custom cryptography in an installer.
- **Sigstore cosign, keyless.** No key to keep, but verification needs cosign or another Sigstore client (certificate chain, transparency log proofs), which no stock computer has. Used instead for the provenance attestations, which anyone can check with `gh attestation verify`.
- **GPG.** Not on stock macOS or Windows, and keyring handling in scripts is fragile.
- **SSH signatures (`ssh-keygen -Y verify`).** Need OpenSSH 8.1 or later; older Windows 10 builds ship 7.7 and the client is an optional feature.
- **Platform code signing only.** Linux has none, and it covers neither the scripts nor the SBOM.

## Consequences

- Nothing changes on computers until the key exists: no key is pinned, so the scripts check checksums as before and only add the notice that the release is unsigned.
- The one-line install fetches `install.sh` from the same release as the programs, so someone who can replace every release file can also replace the script or delete the signature. The signature protects installs that take the script from elsewhere (an administrator's copy, a copy the Genroks API serves from its own deployment) and anyone who checks a release by hand. Making the signature mandatory once a key is pinned is a follow-up for the first signed release.
- The Genroks API must serve `SHA256SUMS.sig`, which needs an entry in its download allowlist. Until then it answers 404 and installs treat every release as unsigned.
- The Windows job signs with a `.pfx`. Publicly trusted code signing keys must now be kept in hardware or a cloud HSM (CA/Browser Forum requirements since June 2023), so the sign command will likely change to the chosen provider's signtool integration; the guard, the timestamp and the verification stay.
- Signed macOS and Windows programs differ from a rebuild by their signatures. The attested unsigned build makes a rebuild comparable anyway.
