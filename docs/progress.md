# Progress

Last updated: 2026-12-11.

## Status

Alpha, for internal testing on Windows, macOS and Linux computers. The agent and the Genroks server side work end to end: install with one command, enrollment, daily signed reports, the computer's asset updated with Genroks' reading, exceptions, revoke and uninstall. Confirmed on Linux (Ubuntu); macOS and Windows checks follow vendor documentation and need the manual test plan ([testing.md](testing.md)).

## Done

### Agent (this repository)

- Protocol v1: JSON Schemas, examples, signature test vector; Go types validated against them.
- Five checks on three operating systems (see [checks.md](checks.md)), each with parser tests over real tool output; device facts with placeholder serial filtering and a hashed machine id.
- Single privileged run that reads the signed-in user's settings (ADR 0007); a due scan waits up to 12 hours for a signed-in user.
- Device key (ECDSA P-256) created at enrollment, every request signed (ADR 0006); clock offset correction; no redirects; TLS 1.2 or newer.
- Hourly OS schedule (systemd timer, LaunchDaemon, Task Scheduler as SYSTEM); scans due every 24 hours plus jitter; heartbeat after 4 hours without contact; outbox of up to 10 reports; revoked devices stay idle.
- Installer (`genroks-agent install`, update by running it again, `--reenroll`, `uninstall`) and `curl` and PowerShell bootstrap scripts with checksum verification (ADR 0008).
- CI on all three operating systems, release workflow, `make dist`.
- End-to-end test (`-tags e2e`) used by the contract test in genroks-v2.

### Genroks server (genroks-v2)

- Database: enrollment tokens (hash only), devices, reports, nonces; asset source "agent". Migration `20261210130000_endpoint_agent` (additive).
- Agent API with schema validation, signature guard (exact bytes, 5 minute clock window, nonces, active devices only, company from the device), rate limits, errors in the protocol format.
- Enrollment matches an earlier agent on the same computer, then the serial number, then creates an asset; assigns the named employee.
- Reports stored once with the hash of their bytes; only the newest scan updates the asset.
- Policy from facts to the asset's five settings (unknown stays unknown, with a reason); agent records count for 7 days; exceptions survive scans; people cannot overwrite agent readings.
- Asset module: "Install agent" dialog with copyable commands, Agent label (and offline hint) per computer, agent readings with reasons and exceptions in the edit dialog, revoke.
- Release files served by the API or redirected (`AGENT_DIST_DIR`, `AGENT_DOWNLOAD_BASE_URL`).
- Tests: protocol contract, signatures, enrollment, replay and clock checks, ingestion, policy, downloads, and the contract test with the real agent.

## Next

1. Run the manual plan on the three test computers; turn every finding into a parser test and a fix; remove **(verify)** marks that are confirmed.
2. Apply the migration on the shared test environment and test the install commands there.
3. Code signing and notarization ([release-and-signing.md](release-and-signing.md)) before any customer computer.
4. Windows screen lock through sleep and "require sign-in on wake".
5. A device overview: agents per company, offline, outdated versions.

## Open questions

| Question | Notes |
|---|---|
| Company-specific thresholds | Screen lock delay and signature age are Genroks defaults (15 minutes, 7 days). Configurable per company? Where in the UI? |
| Update mechanism | Install command again (today), deployment tools, or a signed self-update ([release-and-signing.md](release-and-signing.md#updates)) |
| Key protection on Windows | The device key is a file readable by SYSTEM and Administrators. DPAPI (machine scope) or TPM-backed keys would raise the bar. |
| Report retention | Every report is kept. How long, and should older ones be thinned? |
| Proxies | Only `HTTPS_PROXY` is honored. System proxy settings (Windows, macOS) and PAC files? |
| Silent agents | Notify the company when an agent has not reported for 7 days? |
| Security contact | `SECURITY.md` needs the final address before the repository is public. |
| More checks | Candidates in [checks.md](checks.md#not-in-v1-candidates); each needs a stated purpose. |
