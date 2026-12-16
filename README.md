# Genroks Agents

A lightweight, read-only endpoint agent for [Genroks](https://genroks.com). It runs on Windows, macOS and Linux computers, checks a small set of security settings about once a day, and reports the facts to Genroks. Genroks evaluates them against the company's own policy and uses them as technical evidence, next to uploads, cloud integrations and platform modules.

> **Status: alpha, for internal testing.** The five v1 checks, enrollment, signed reporting, the hourly schedule and `curl` installation work. Behavior on real macOS and Windows machines still has to be confirmed ([docs/testing.md](docs/testing.md)). Builds are not code signed yet; the release pipeline is ready for the certificates ([docs/release-and-signing.md](docs/release-and-signing.md)). See [docs/progress.md](docs/progress.md).

## What it is, and what it is not

| It is | It is not |
|---|---|
| Read-only: it observes, it never changes a setting | An antivirus, EDR or MDM |
| Small: one ~3 MB program, started by the OS each hour, done in seconds | A background process that stays in memory |
| Narrow: five security facts and basic device identity | Employee monitoring: no activity, files, messages or browsing |
| One more evidence source inside Genroks | A separate compliance product |

Checks: disk encryption, screen lock, firewall, antivirus or EDR, OS updates. Details per operating system: [docs/checks.md](docs/checks.md).

## How it works

```mermaid
flowchart LR
  subgraph Device["Computer"]
    S["OS scheduler, hourly"] --> A["genroks-agent run"]
    A --> C["Read-only collectors"]
    A --> O["Outbox (if offline)"]
  end
  A -- "HTTPS, signed with the device key" --> G["Genroks"]
  G --> E["Assets, Team, evidence"]
```

The agent reports **facts** ("the screen locks after 600 seconds"). Genroks decides **pass or fail** ("policy says 300 seconds"). Anything the agent cannot determine is reported as unknown, and unknown never counts as passed.

## Install (testing)

An administrator creates a one-time install command in Genroks. On the computer:

```sh
# macOS and Linux (Terminal)
curl -fsSL https://<server>/agent/v1/install.sh | sudo sh -s -- --server https://<server> --token gae_...
```

```powershell
# Windows (PowerShell, "Run as administrator")
& ([scriptblock]::Create((irm https://<server>/agent/v1/install.ps1))) -Server https://<server> -Token gae_...
```

Full instructions, including a local test server: [docs/install.md](docs/install.md).

## Commands

| Command | What it does |
|---|---|
| `genroks-agent scan [--summary]` | Runs every check now and prints the report (`--summary`: in plain words). Sends nothing. |
| `genroks-agent install --server URL --token TOKEN` | Installs, connects to Genroks, runs the first check. |
| `genroks-agent status` | Connection, last and next scan, waiting reports, last problem. |
| `genroks-agent run [--scan-now]` | What the OS scheduler runs hourly: send, scan when due, heartbeat. |
| `genroks-agent uninstall` | Removes the program, schedule and local data, and tells Genroks. |

## Build

Requires Go (version in `go.mod`). No cgo, no system libraries.

```sh
make build && ./bin/genroks-agent scan --summary   # try it locally, nothing is sent
make check                               # format, vet for all three OS, tests
make dist                                # binaries, install scripts and SHA256SUMS in dist/
make release VERSION=x.y.z               # the same plus the SBOM, as the release workflow builds it
```

## Documentation

| Document | Read it to learn |
|---|---|
| [docs/progress.md](docs/progress.md) | What is done, what is next, open questions |
| [docs/testing.md](docs/testing.md) | How to test on real Windows, macOS and Linux machines |
| [docs/architecture.md](docs/architecture.md) | Components, execution model, security boundaries |
| [docs/decisions/](docs/decisions/) | Why each major choice was made |
| [docs/protocol.md](docs/protocol.md) | Wire protocol, enrollment, request signing |
| [docs/checks.md](docs/checks.md) | Every check per OS: method, permissions, limits |
| [docs/privacy.md](docs/privacy.md) | What is and is not collected |
| [docs/install.md](docs/install.md) | Installing, updating and removing |
| [docs/release-and-signing.md](docs/release-and-signing.md) | Releases, signing, how to verify and rebuild a release |
| [docs/backend-integration.md](docs/backend-integration.md) | What the Genroks server does with the data |
| [docs/development.md](docs/development.md) | Code layout, testing, adding a check |

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The repository is public, and so are its releases: anyone can read what the agent does and check the published checksums.
