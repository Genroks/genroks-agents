# Genroks Agents

A lightweight, read-only endpoint agent for [Genroks](https://genroks.com). It runs quietly on Windows, macOS and Linux computers, observes a small set of security settings about once a day, and reports the facts to Genroks. Genroks evaluates them against the company's own policy and uses them as technical evidence next to its other sources.

> **Status: pre-alpha.** The protocol, the collector framework and the first Linux collector exist. Enrollment, upload, installers and most collectors do not. See [docs/progress.md](docs/progress.md).

## What it is, and what it is not

| It is | It is not |
|---|---|
| Read-only: it observes, it never changes anything | An antivirus, EDR or MDM |
| Small: scheduled runs, no resident process, no UI | Remote administration: no shell, no remote commands |
| Narrow: a handful of security facts, no personal content | Employee monitoring: no activity, files, messages or browsing |
| One more evidence source inside Genroks | A separate compliance product |

Checks in the first release: disk encryption, screen lock, firewall, antivirus or EDR presence, OS version and updates, plus basic device identity. The full list and how each is collected is in [docs/checks.md](docs/checks.md).

## How it works

```mermaid
flowchart LR
  subgraph Device["Employee computer"]
    T["OS scheduler: systemd timer, launchd, Task Scheduler"] --> A["genroks-agent (runs, scans, exits)"]
    A --> C["Collectors: read-only, allowlisted tools"]
  end
  A -- "HTTPS, signed with device key" --> G["Genroks Cloud"]
  G --> E["Existing check pipeline, Assets, Team, evidence"]
```

The agent reports **facts** (for example "screen locks after 600 seconds"). Genroks decides **pass or fail** (for example "policy says 300 seconds"). Anything the agent cannot determine is reported as unknown and is never treated as passed.

More: [architecture](docs/architecture.md), [protocol](docs/protocol.md), [privacy](docs/privacy.md), [installation](docs/install.md).

## Try it

Requires Go (see `go.mod`). Nothing is sent anywhere.

```sh
make build
./bin/genroks-agent scan      # prints the report as JSON
```

## Repository layout

| Path | Purpose |
|---|---|
| `protocol/v1/` | Canonical JSON Schemas and examples of everything on the wire |
| `cmd/genroks-agent/` | Command line entry point |
| `internal/` | Collectors, scan runner, tool runner, device facts, protocol types |
| `docs/` | Architecture, decisions, protocol, checks, privacy, install, release, progress |
| `packaging/` | Per-OS service and installer definitions (planned) |

## Documentation

| Document | Read it to learn |
|---|---|
| [docs/progress.md](docs/progress.md) | What is done, what is next, open questions |
| [docs/architecture.md](docs/architecture.md) | Components, execution model, data flow, security boundaries |
| [docs/decisions/](docs/decisions/) | Why each major choice was made (ADRs) |
| [docs/protocol.md](docs/protocol.md) | Wire protocol, enrollment, signing, versioning |
| [docs/checks.md](docs/checks.md) | Every check: purpose, method per OS, permissions, limits |
| [docs/privacy.md](docs/privacy.md) | What is and is not collected, retention, uninstall |
| [docs/install.md](docs/install.md) | How employees and administrators will install it |
| [docs/release-and-signing.md](docs/release-and-signing.md) | What is needed to ship signed installers |
| [docs/backend-integration.md](docs/backend-integration.md) | How Genroks consumes the data |
| [docs/development.md](docs/development.md) | Building, testing and adding a collector |

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The repository is private for now and is intended to be opened later, so it is written to be public-safe from the first commit.
