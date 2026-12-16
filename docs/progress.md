# Progress

Last updated: 2026-12-16.

## Status

Alpha, for internal testing on Windows, macOS and Linux computers. The agent and the Genroks server side work end to end: install with one command (guided, with live confirmation), enrollment, daily signed reports, the Endpoint agents page in Genroks, the computer's asset updated with Genroks' reading, exceptions, revoke and uninstall. Confirmed on Linux (Ubuntu, enrolled against a local Genroks); macOS and Windows checks follow vendor documentation and need the manual test plan ([testing.md](testing.md)).

## Done

### Agent (this repository)

- Protocol v1: JSON Schemas, examples, signature test vector; Go types validated against them.
- Five checks on three operating systems (see [checks.md](checks.md)), each with parser tests over real tool output; device facts with placeholder serial filtering and a hashed machine id.
- Single privileged run that reads the signed-in user's settings (ADR 0007); a due scan waits up to 12 hours for a signed-in user.
- Device key (ECDSA P-256) created at enrollment, every request signed (ADR 0006); clock offset correction; no redirects; TLS 1.2 or newer.
- Hourly OS schedule (systemd timer, LaunchDaemon, Task Scheduler as SYSTEM); scans due every 24 hours plus jitter; heartbeat after 4 hours without contact; outbox of up to 10 reports; revoked devices stay idle.
- Installer (`genroks-agent install`, update by running it again, `--reenroll`, `uninstall`) and `curl` and PowerShell bootstrap scripts with checksum verification (ADR 0008).
- CI on all three operating systems, release workflow, `make dist`.
- Release pipeline ready for signing (ADR 0009): every release gets a CycloneDX SBOM and GitHub build provenance attestations; macOS signing and notarization, Windows signing and the signature of `SHA256SUMS` run once their secrets exist and skip with a notice until then. The install scripts check `SHA256SUMS.sig` against a pinned release key (none pinned yet) and say when a release is unsigned. `make release` builds the unsigned release locally; signature tests run on all three operating systems (OpenSSL, LibreSSL, Windows PowerShell 5.1 and PowerShell 7).
- End-to-end test (`-tags e2e`) used by the contract test in genroks-v2.
- Terminal output for people: steps with color and symbols (plain text when piped), the settings Genroks received after install, `status`, `uninstall`, and `scan --summary` in plain words.

### Genroks server (genroks-v2)

- Database: enrollment tokens (hash only), devices, reports, nonces; asset source "agent". Migration `20261210130000_endpoint_agent` (additive).
- Agent API with schema validation, signature guard (exact bytes, 5 minute clock window, nonces, active devices only, company from the device), rate limits, errors in the protocol format.
- Enrollment matches an earlier agent on the same computer, then the serial number, then creates an asset; assigns the named employee.
- Reports stored once with the hash of their bytes; only the newest scan updates the asset.
- Policy from facts to the asset's five settings (unknown stays unknown, with a reason); agent records count for 7 days; exceptions survive scans; people cannot overwrite agent readings.
- Asset module: "Install agent", Agent label (and offline hint) per computer linking to the computer on the Endpoint agents page, a read-only summary of the readings in the edit dialog.
- Endpoint agents page (sidebar, next to Assets): computers reporting, meeting A.8.1 and needing attention; each setting across all computers (also a filter); per computer the facts, reasons, exceptions with who approved them and when, A.8.1 status and recent checks; laptops and desktops without an agent (install for exactly that asset); install commands not used yet (cancel); a "How it works" guide with a note for employees.
- Guided install: what will happen, instructions per operating system, then a live confirmation and the first check. Migration `20261211100000_agent_token_asset` (additive) links an install command to an asset.
- Release files served by the API or redirected (`AGENT_DIST_DIR`, `AGENT_DOWNLOAD_BASE_URL`). Production redirects to the public GitHub release.
- Tests: protocol contract, signatures, enrollment, replay and clock checks, ingestion, policy, downloads, and the contract test with the real agent.

## Next

1. Run the manual plan on the three test computers; turn every finding into a parser test and a fix; remove **(verify)** marks that are confirmed.
2. Apply the migrations on the shared test environment and test the install commands there.
3. Signing before any customer computer ([release-and-signing.md](release-and-signing.md#what-still-waits)): Apple Developer ID and an App Store Connect API key, a Windows code signing certificate, the release key ceremony, `SHA256SUMS.sig` served by the Genroks API; then the first signed release, checked on real Windows and macOS computers, and a mandatory signature in the install scripts.
4. Windows screen lock through sleep and "require sign-in on wake".
5. Notify admins when a computer stops reporting or a setting stops being in place; show outdated agent versions on the Endpoint agents page.

## Open questions

| Question | Notes |
|---|---|
| Company-specific thresholds | Screen lock delay and signature age are Genroks defaults (15 minutes, 7 days). Configurable per company? Where in the UI? |
| Update mechanism | Install command again (today), deployment tools, or a signed self-update ([release-and-signing.md](release-and-signing.md#updates)) |
| Windows signing provider | A `.pfx` from a CA (rarely possible since keys must be in hardware), a hardware token, or a cloud signing service. The sign command in the release workflow follows the choice ([release-and-signing.md](release-and-signing.md#windows)) |
| Key protection on Windows | The device key is a file readable by SYSTEM and Administrators. DPAPI (machine scope) or TPM-backed keys would raise the bar. |
| Report retention | Every report is kept. How long, and should older ones be thinned? |
| Proxies | Only `HTTPS_PROXY` is honored. System proxy settings (Windows, macOS) and PAC files? |
| Silent agents | Notify the company when an agent has not reported for 7 days? |
| Security contact | Reports go through GitHub private vulnerability reporting ([SECURITY.md](../SECURITY.md)). A security email address in addition? |
| More checks | Candidates in [checks.md](checks.md#not-in-v1-candidates); each needs a stated purpose. |
