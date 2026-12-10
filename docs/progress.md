# Progress

The living tracker for this project. Update it in every working session: tick items, add open questions, link decisions. Last updated: 2026-12-10.

## Where we are

Foundation is in place: repository, license, documentation, decision records, protocol v1 schemas with validated examples, a collector framework with honest statuses, and the first Linux collector. The agent can run a local scan that prints a report. Nothing is sent anywhere yet.

## Done

- [x] Separate repository, Apache-2.0, public-safe conventions ([ADR 0001](decisions/0001-separate-repository.md), [0004](decisions/0004-apache-2-license.md))
- [x] Language and execution model decided ([0002](decisions/0002-go-native-collectors.md), [0003](decisions/0003-scheduled-execution.md), [0005](decisions/0005-facts-not-verdicts.md))
- [x] Protocol v1 schemas (report, enroll, heartbeat) and examples, validated in tests
- [x] Collector framework: per-collector timeout, panic safety, unknown never carries a value
- [x] Allowlisted tool runner with output cap and minimal environment
- [x] Linux `disk_encryption` collector (root volume on dm-crypt or LUKS)
- [x] Linux device facts (OS release, model, serial where readable, hashed machine id)
- [x] CLI: `version`, `scan`
- [x] Cross-compile for Linux, macOS and Windows on amd64 and arm64 (about 3 MB each)
- [x] CI: tests on three operating systems, format check, cross build, govulncheck

## Next

Milestone 1: **real checks on all three OS, local only**

- [ ] Linux: `firewall`, `os_updates`, `screen_lock` (GNOME, KDE), `endpoint_protection`
- [ ] macOS: device facts, `disk_encryption`, `firewall`, `os_updates`, `screen_lock`, `endpoint_protection`
- [ ] Windows: device facts, `disk_encryption`, `firewall`, `os_updates`, `screen_lock`, `endpoint_protection`
- [ ] Verify every method marked **(verify)** in [checks.md](checks.md) on a real or virtual machine
- [ ] Measure idle and peak memory, CPU, scan duration, binary and payload size per OS

Milestone 2: **talk to Genroks**

- [ ] Sign off [ADR 0006](decisions/0006-device-identity-and-signed-requests.md) (device keys and signed requests)
- [ ] `enroll`, key generation and protected local storage per OS
- [ ] `report` and `heartbeat` with spool, backoff, jitter, idempotency
- [ ] Platform side: provider, ingestion endpoints, device to Asset matching, employee link (plan lives with the platform)

Milestone 3: **install and run by itself**

- [ ] systemd units, launchd plists, Task Scheduler definitions in `packaging/`
- [ ] Installers: MSI, pkg, deb, rpm, install script
- [ ] Uninstall and revocation flow
- [ ] Proxy support

Milestone 4: **ship**

- [ ] Code signing and notarization ([release-and-signing.md](release-and-signing.md))
- [ ] Update mechanism decision and implementation
- [ ] Employee transparency notice template, DPIA input
- [ ] Threat model document
- [ ] Before making the repository public: security contact, trademark note, history review

## Open questions

| # | Question | Who | Notes |
|---|---|---|---|
| 1 | Device identity: signed requests or mutual TLS? | CTO | ADR 0006 proposes signed requests |
| 2 | Update mechanism: package repositories, self-update, or both? | CTO | Undecided, see release doc |
| 3 | Which asset source and off-premises rule apply to agent-reported computers? | Platform | Existing rule treats integration-sourced assets as off-premises, which is wrong for office laptops |
| 4 | Security contact address for the public repository | Genroks | Needed before going public |
| 5 | How are evidence fulfillment rules combined with agent tests? | Platform | Depends on the evidence engine decisions on the platform side |
| 6 | Retention period for device reports | Genroks | Proposed in privacy doc |
| 7 | BYOD: restricted collection profile? | Genroks | Policy question, not code |

## Decision log

| Date | Decision |
|---|---|
| 2026-12-10 | Separate repository, Apache-2.0, Go with native collectors, scheduled runs, facts not verdicts, signing deferred until the agent works |

## Testing notes

Developed on Linux. Windows and macOS builds and unit tests run in CI. Real behavior of BitLocker, FileVault and desktop screen lock needs virtual machines or real devices and is not yet verified.

First local result worth noting: running the Linux collector on the author's laptop correctly reported the root volume as not encrypted.
