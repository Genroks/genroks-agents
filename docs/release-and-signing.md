# Release and signing

Status: **deferred**. Signing is set up after the agent works and has been tested. This page records what will be needed so nothing is forgotten, and what happens without it.

## What happens without signing

Unsigned builds work for development and testing, but real users notice:

| OS | Unsigned installer downloaded in a browser | Notes |
|---|---|---|
| macOS | Gatekeeper blocks it ("cannot be opened because the developer cannot be verified"). Users must right-click, Open, or approve it in Settings | Binaries fetched by a script (for example with `curl`) are not quarantined, so a scripted install avoids the dialog. That is acceptable for testing, not a polished experience |
| Windows | SmartScreen warns about an unknown publisher until the file has reputation. Users can choose "Run anyway" | A signed installer reduces warnings. Reputation builds over time |
| Linux | `.deb` and `.rpm` install without signatures, but package repositories (apt, dnf) expect a signing key | Direct downloads are fine for early testing |

Devices managed by an MDM can install unsigned packages that the administrator has approved, so early design partners can run on unsigned builds with guidance. Established agents from other vendors ship signed and notarized installers, which is the standard to meet before general availability.

## What we will need

| Area | Needed | Notes |
|---|---|---|
| macOS | Apple Developer Program membership; a Developer ID Application certificate and a Developer ID Installer certificate; notarization with `notarytool`; stapling | Annual fee. Notarization runs in CI with API key credentials |
| Windows | A code signing certificate or a cloud signing service | Options include an EV or OV certificate and Azure Trusted Signing. Check current requirements, price and eligibility when we get here |
| Linux | A GPG signing key for deb and rpm repositories | Keep the private key offline or in a hardware-backed store |
| All | Reproducible builds, checksums, an SBOM, and signed provenance (for example Sigstore cosign and SLSA provenance) | Lets customers verify what they run |
| Updates | An update signing key separate from the installer certificates | See below |

All signing keys live in a secrets manager or hardware module, never in the repository. Only protected release workflows can use them.

## Update mechanism (undecided)

| Option | Idea | Trade-off |
|---|---|---|
| OS package repositories | Linux updates through apt or dnf, macOS and Windows through MDM or a periodic re-install | Least code, but relies on customers' tooling |
| Self-update | The agent checks the heartbeat response for a newer version, downloads a signed artifact, verifies signature and checksum, replaces itself, and can roll back | Best experience, most security-critical code |

Whichever is chosen: verify a cryptographic signature before installing, never accept unsigned artifacts, support rollback, and keep the update key separate and offline.

## Release checklist (draft)

1. All tests pass on Linux, macOS and Windows in CI. `make cross` builds six targets.
2. Version bump and changelog entry. Tag `vX.Y.Z`.
3. A protected workflow builds, signs, notarizes, generates the SBOM and provenance, and uploads artifacts with checksums.
4. Smoke test installers on clean virtual machines for each OS.
5. Staged rollout: Genroks' own devices, then design partners, then everyone.
6. Publish release notes. Keep the previous version available for rollback.
