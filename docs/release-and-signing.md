# Releases and code signing

## Today

| | State |
|---|---|
| Build | `make dist VERSION=x.y.z`: static Go binaries for Windows, macOS and Linux (x64 and ARM64), built with `-trimpath`, plus `install.sh`, `install.ps1`, `VERSION` and `SHA256SUMS` |
| Release | Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`, which builds `dist/` and attaches it to a GitHub release |
| Distribution | The Genroks API redirects downloads to the public GitHub release (`AGENT_DOWNLOAD_BASE_URL=https://github.com/Genroks/genroks-agents/releases/latest/download`), or serves files from `AGENT_DIST_DIR` for local testing, see [backend-integration.md](backend-integration.md#configuration-api) |
| Integrity | The install scripts refuse a binary whose SHA-256 does not match `SHA256SUMS` |
| Signing | **None.** The checksums come over the same channel as the binaries, so they protect against corruption, not against a compromised server |

This is enough for internal testing. It is not enough for customers.

## Before customer use

### macOS

- An Apple Developer ID Application certificate (Apple Developer Program membership of the company).
- Sign with the hardened runtime: `codesign --sign "Developer ID Application: ..." --options runtime --timestamp genroks-agent-darwin-*`.
- Notarize (`xcrun notarytool submit` of a zip with both binaries) and check the result. A command-line binary cannot be stapled; Gatekeeper checks notarization online on first run.
- For managed deployment (MDM), a signed and notarized installer package (`.pkg`, Developer ID Installer certificate) that installs the binary and the LaunchDaemon. MDM can then also grant the agent rights without prompts.
- Signing needs macOS: a macOS CI runner with the certificate in a temporary keychain.

### Windows

- An Authenticode code signing certificate (OV or EV, or a cloud signing service), kept in a hardware module or the signing service, never in the repository.
- Sign with a timestamp: `signtool sign /fd SHA256 /tr <timestamp server> /td SHA256 genroks-agent-windows-*.exe`.
- Signed binaries build SmartScreen and endpoint protection reputation and let customers allow the agent by publisher.
- Optional later: an MSI for deployment through Intune or Group Policy.

### Linux and the checksums

- Sign `SHA256SUMS` (for example with minisign, GPG or Sigstore cosign) and publish the public key in this repository and on the Genroks website.
- The install script then verifies the signature of `SHA256SUMS` with the pinned public key before trusting any checksum.

### Supply chain

- Software bill of materials per release (for example `cyclonedx-gomod`), attached to the release.
- Build provenance (GitHub artifact attestations) so customers can check that a binary came from this repository's workflow.
- `govulncheck` already runs in CI; Dependabot keeps the one dependency (`golang.org/x/sys`) current.
- Reproducible builds: same Go version, `-trimpath`, version stamped from the tag; document how to rebuild and compare.

## Updates

Undecided ([progress.md](progress.md)). The agent has no self-update and Genroks cannot instruct it to download or run anything. Options:

1. Run the install command again (works today, keeps the connection).
2. Software deployment tools (MDM, Intune, package managers) with signed packages.
3. A self-update limited to signed releases: the agent would check the release signature against a key built into it, never act on a URL or command from the server, and keep the previous version to roll back.

Option 3 is convenient but is the most security-sensitive feature the agent would have; it needs its own decision record and review before any code.
