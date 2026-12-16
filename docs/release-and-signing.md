# Releases and code signing

## Today

| | State |
|---|---|
| Build | `make release VERSION=x.y.z`: static Go binaries for Windows, macOS and Linux (x64 and ARM64), built with `-trimpath`, plus `install.sh`, `install.ps1`, `VERSION`, the SBOM `genroks-agent.cdx.json` and `SHA256SUMS`. `make dist` builds the same without the SBOM, for test servers. |
| Release | Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml` ([below](#release-workflow)), which builds, signs what its secrets allow, attests provenance and publishes a GitHub release |
| Distribution | The Genroks API redirects downloads to the public GitHub release (`AGENT_DOWNLOAD_BASE_URL=https://github.com/Genroks/genroks-agents/releases/latest/download`), or serves files from `AGENT_DIST_DIR` for local testing, see [backend-integration.md](backend-integration.md#configuration-api) |
| Integrity | The install scripts refuse a binary whose SHA-256 does not match `SHA256SUMS`. Once a release key is pinned in them, they also refuse a `SHA256SUMS` whose published signature does not verify ([ADR 0009](decisions/0009-signed-releases.md)) |
| SBOM and provenance | **Live from the next release.** Every release contains a CycloneDX SBOM, and GitHub artifact attestations record that each file was built by this repository's release workflow |
| Signing | **Ready, not active.** There is no Apple Developer ID, no Windows code signing certificate and no release key yet, so the signing jobs skip with a notice and releases are unsigned. The install scripts then print "Unsigned release: only the SHA-256 checksum was checked" |

Unsigned releases are enough for internal testing. They are not enough for customers: see [what still waits](#what-still-waits).

## Release workflow

| Job | Runner | Does | Needs | Without its secrets |
|---|---|---|---|---|
| Build | Ubuntu | Checks the tag (`v1.2.3`, optionally `-rc.1`), runs the tests, `make release`, writes the rebuild command to the run summary | nothing | |
| Sign and notarize (macOS) | macOS | Imports the Developer ID certificate into a temporary keychain, signs both darwin binaries (hardened runtime, secure timestamp, identifier `com.genroks.agent`), notarizes them with `notarytool`, verifies | `MACOS_*` secrets | Skips with a notice |
| Sign (Windows) | Windows | Signs both `.exe` files with signtool (SHA-256, RFC 3161 timestamp), verifies with `signtool verify /pa` and `Get-AuthenticodeSignature` | `WINDOWS_*` secrets | Skips with a notice |
| Checksums and release signature | Ubuntu | Replaces the binaries with the signed ones, writes `SHA256SUMS` again, signs it (`SHA256SUMS.sig`) and checks the signature with the key pinned in `install.sh` | `SUMS_SIGNING_KEY` | Skips with a notice, no `SHA256SUMS.sig` |
| Build provenance | Ubuntu | Attests every file in `SHA256SUMS`, and the unsigned build when anything was signed | OIDC token only | |
| Publish | Ubuntu | Creates the GitHub release with all files | `GITHUB_TOKEN` (`contents: write`) | |

Each job has only the permissions it needs. Actions are pinned to full commit SHAs, release builds use no Go cache, and a signing job with only some of its secrets set fails the release instead of publishing it unsigned. `govulncheck` runs in CI on every change; Dependabot keeps `golang.org/x/sys` and the pinned actions current.

## Secrets

Add them under **Settings, Environments, `release`** (the workflow creates the environment on its first run); repository secrets work too. Limit the environment's deployments to tags matching `v*`, so a workflow run on a branch cannot read them.

| Name | Content | Job |
|---|---|---|
| `MACOS_CERTIFICATE_P12` | The Developer ID Application certificate with its private key, exported from Keychain Access as `.p12`, base64 encoded (`base64 -i developer-id.p12`) | macOS |
| `MACOS_CERTIFICATE_PASSWORD` | The password of that `.p12` | macOS |
| `MACOS_NOTARY_KEY` | The text of the App Store Connect API key file `AuthKey_<key id>.p8` (a team key with the Developer role) | macOS |
| `MACOS_NOTARY_KEY_ID` | Its key ID | macOS |
| `MACOS_NOTARY_ISSUER_ID` | The issuer ID shown above the team keys | macOS |
| `WINDOWS_CERTIFICATE_PFX` | The Authenticode certificate with its private key as `.pfx`, base64 encoded (`[Convert]::ToBase64String([IO.File]::ReadAllBytes('codesign.pfx'))`) | Windows |
| `WINDOWS_CERTIFICATE_PASSWORD` | The password of that `.pfx` | Windows |
| `SUMS_SIGNING_KEY` | The release key: ECDSA P-256 private key, PEM ([key ceremony](#key-ceremony)) | Checksums |

Optional repository variable `WINDOWS_TIMESTAMP_URL`: the RFC 3161 timestamp server of the certificate's CA. Without it the job uses `http://timestamp.digicert.com`.

## macOS

- An Apple Developer ID Application certificate (Apple Developer Program membership of the company) and an App Store Connect API key for notarization.
- The workflow signs with `codesign --options runtime --timestamp --identifier com.genroks.agent`, without entitlements: the agent needs no exception from the hardened runtime. A future check that needs one must add it explicitly and document why.
- Notarization submits a zip of both binaries and fails the release unless the status is `Accepted`; the notary log is printed either way. A command-line binary cannot be stapled: Gatekeeper checks notarization online when a quarantined copy first runs. Files fetched by `curl` carry no quarantine flag, so for scripted installs signing mostly matters for MDM, endpoint protection reputation and allow-listing by Team ID.
- For managed deployment (MDM), later: a signed and notarized installer package (`.pkg`, Developer ID Installer certificate) that installs the binary and the LaunchDaemon. MDM can then also grant the agent rights without prompts.

## Windows

- An Authenticode code signing certificate (OV or EV). Signed binaries build SmartScreen and endpoint protection reputation and let customers allow the agent by publisher.
- The workflow signs with `signtool sign /fd SHA256 /tr <timestamp server> /td SHA256` from a `.pfx` in a secret. Publicly trusted code signing keys must be kept in hardware or a cloud HSM (CA/Browser Forum requirements since June 2023), so most CAs no longer issue exportable `.pfx` files. When the certificate comes as a token or signing service, the sign command in the job changes to that provider's signtool integration (for example `/dlib` for Azure Trusted Signing, or the CA's key storage provider); the guard, the timestamp and the verification stay.
- Optional later: an MSI for deployment through Intune or Group Policy.

## Release key for SHA256SUMS

[ADR 0009](decisions/0009-signed-releases.md). An ECDSA P-256 key signs `SHA256SUMS`. `install.sh` checks the signature with `openssl` (LibreSSL on macOS), `install.ps1` with the .NET `ECDsa` class. Both pin the same public key: `SUMS_PUBLIC_KEY` in `install.sh`, `$SumsPublicKey` in `install.ps1`, base64 of the DER public key. `make check` (and CI) fails when the two differ.

**Current key: none yet.**

### Key ceremony

Once, by a maintainer, on a trusted computer with OpenSSL 3:

1. Create the key and print the public key and its fingerprint:

   ```sh
   umask 077
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out release-key.pem
   openssl pkey -in release-key.pem -pubout -outform DER | openssl base64 -A; echo   # public key, one line
   openssl pkey -in release-key.pem -pubout -outform DER | openssl dgst -sha256      # fingerprint
   ```

2. Paste the content of `release-key.pem` as the secret `SUMS_SIGNING_KEY` of the `release` environment.
3. Keep one encrypted offline backup, for example `openssl pkey -in release-key.pem -aes256 -out release-key.backup.pem` stored in the company password manager, then delete `release-key.pem`.
4. Pin the public key line in `packaging/install.sh` (`SUMS_PUBLIC_KEY='...'`) and `packaging/install.ps1` (`$SumsPublicKey = '...'`), replace "none yet" above with the key in PEM form, its fingerprint and the date, and run `make check`.
5. In the Genroks API, add `SHA256SUMS.sig` to the release files it serves (`RELEASE_FILE` in `agent-downloads.service.ts`). Until then it answers 404 and installs treat releases as unsigned.
6. Tag the release. The workflow signs `SHA256SUMS` and refuses to publish if the signature does not verify with the pinned key.

### Rotation and loss

- **Planned rotation:** run the ceremony again, replace the secret and the pinned key in the same release, and list the old public key below the new one for older releases. Saved copies of an older install script then refuse new releases; use the script of the current release.
- **Suspected compromise:** delete the secret at once, rotate, publish a new release (so `latest` moves) and note which releases the old key signed after the suspected date.
- **Lost key:** rotate. Older releases stay verifiable with their published public key.

## Verify a release by hand

```sh
# 1. SHA256SUMS was signed with the release key (signed releases; the published key saved as release-key.pub.pem)
openssl dgst -sha256 -verify release-key.pub.pem -signature SHA256SUMS.sig SHA256SUMS
# 2. The downloaded files match SHA256SUMS (macOS: shasum -a 256 --check SHA256SUMS with all files present)
sha256sum --check --ignore-missing SHA256SUMS
# 3. The files were built by this repository's release workflow
gh attestation verify genroks-agent-linux-amd64 --repo Genroks/genroks-agents
# 4. macOS: Developer ID signature with hardened runtime and timestamp
codesign --verify --strict --verbose=2 genroks-agent-darwin-arm64
codesign --display --verbose=4 genroks-agent-darwin-arm64
```

```powershell
# Windows: Authenticode signature and timestamp
Get-AuthenticodeSignature .\genroks-agent-windows-amd64.exe | Format-List Status, SignerCertificate, TimeStamperCertificate
```

`genroks-agent.cdx.json` lists the modules compiled into the programs and the Go version, for vulnerability and license checks.

## Rebuild and compare

Builds are reproducible: same Go version, `-trimpath`, no cgo, version and commit stamped from the tag. The release run's summary shows the exact command, for example:

```sh
git clone https://github.com/Genroks/genroks-agents && cd genroks-agents && git checkout v0.2.0
GOTOOLCHAIN=go1.27.5 make release VERSION=0.2.0 COMMIT=abc1234
cd dist && sha256sum --check /path/to/the/release/SHA256SUMS
```

Use a clean checkout and no `GOFLAGS`, `GOAMD64` or `GOARM64` overrides. The Linux binaries, the scripts, `VERSION` and the SBOM then match byte for byte. Signed macOS and Windows binaries differ by their signature; compare the rebuilt unsigned file with the attested unsigned build instead: `gh attestation verify dist/genroks-agent-windows-amd64.exe --repo Genroks/genroks-agents`.

## What still waits

| Item | Needs |
|---|---|
| macOS signing and notarization | Apple Developer Program membership, a Developer ID Application certificate and an App Store Connect API key, then the five `MACOS_*` secrets |
| Windows signing | A code signing certificate. If it comes as a token or signing service, the sign command changes ([Windows](#windows)) |
| Signed `SHA256SUMS` | The [key ceremony](#key-ceremony), and `SHA256SUMS.sig` served by the Genroks API |
| Real computers | After the first signed release: install on Windows and macOS test machines (SmartScreen, Gatekeeper, endpoint protection), [testing.md](testing.md) |
| Mandatory signature | Once signed releases exist, the scripts should refuse an unsigned release when a key is pinned (test servers would sign their builds or pass an explicit option) |
| Packages | `.pkg` for MDM, MSI for Intune or Group Policy |

## Updates

Undecided ([progress.md](progress.md)). The agent has no self-update and Genroks cannot instruct it to download or run anything. Options:

1. Run the install command again (works today, keeps the connection).
2. Software deployment tools (MDM, Intune, package managers) with signed packages.
3. A self-update limited to signed releases: the agent would check the release signature against a key built into it, never act on a URL or command from the server, and keep the previous version to roll back.

Option 3 is convenient but is the most security-sensitive feature the agent would have; it needs its own decision record and review before any code.
