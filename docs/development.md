# Development

Read [AGENTS.md](../AGENTS.md) first: the hard rules (read-only, no remote commands, unknown is not a pass, collect the minimum, public-safe) apply to every change.

## Setup

Go as in `go.mod` and GNU make, nothing else: no cgo, no system libraries. `make check` also runs the install scripts' signature test, which needs the `openssl` command (present on macOS and most Linux systems); `make release` downloads the pinned SBOM generator. (`npx make` runs an unrelated npm package that cannot read this Makefile.)

```sh
make build && ./bin/genroks-agent scan --summary   # what this machine would report; nothing is sent
make check                               # format, vet for Linux, macOS and Windows, tests
make dist VERSION=0.1.0-test             # release files in dist/ (replaced only when the build succeeds)
make release VERSION=0.1.0-test          # the same plus the SBOM: the unsigned release, as the release workflow builds it
```

## Layout

The package table in [AGENTS.md](../AGENTS.md#where-things-are) lists every directory. The flow of one run:

```mermaid
flowchart LR
  M["cmd/genroks-agent"] --> A["internal/agent: Run"]
  A --> O["internal/state: config, key, state, outbox"]
  A --> S["internal/scan: one run of all collectors"]
  S --> C["internal/collector: collect_os.go gathers, os_parsers.go interprets"]
  C --> R["internal/runner: allowlisted tools only"]
  C --> U["internal/session: signed-in user"]
  A --> CL["internal/client: signed HTTPS"]
```

## Rules for code

- **Gather and interpret separately.** `collect_<os>.go` (build tags) only runs tools and reads files. `<os>_parsers.go` (no build tags) turns the output into a value and is tested on every OS, with output captured from real machines.
- **External tools** run only through `internal/runner`, by absolute path from the platform allowlist (`collector.Allowlist()`), with fixed arguments, a timeout and an output cap. On Linux and macOS the tool must be owned by root and not writable by others.
- **Windows**: read CIM, COM or the registry and print JSON from a fixed PowerShell script. Never parse text meant for people: it is localized.
- **Statuses**: only `collected` carries a value. When the answer is not certain, report `unavailable`, `unsupported`, `permission_denied`, `timeout` or `error` with a reason. `scan.runOne` and the schema reject anything else.
- **No verdicts**: report what was observed (seconds, flags, ages). Thresholds belong to Genroks.
- **Errors and logs** never contain collected values, user names or file contents.

## Adding a check

Follow [checks.md](checks.md#adding-a-check): schema and example first, then Go type, parser with tests, gathering, allowlist, documentation ([checks.md](checks.md), [privacy.md](privacy.md), changelog, [progress.md](progress.md)). The Genroks server needs the same schema (below) and a rule in its policy.

## Changing the protocol

1. Change `protocol/v1` (schemas, examples, and the signature vector only if signing changes). Additive changes only within v1.
2. Update `internal/protocol` and run `make check`: the tests validate the examples and generated reports against the schemas.
3. In genroks-v2, run `node apps/api/scripts/sync-agent-protocol.mjs /path/to/genroks-agents` and its tests. The API test that compares the copied schemas with this repository fails until the copy is updated.
4. Record the change in [protocol.md](protocol.md) and the changelog.

## Tests

| Kind | Where |
|---|---|
| Parsers | `internal/collector/*_parsers_test.go`, `internal/device`, `internal/session`: real tool output, no machine access |
| Protocol | `internal/protocol/schema_test.go`: examples, round trips, signature vector, invalid reports |
| Client | `internal/client`: a local HTTPS server checks every signature |
| Agent | `internal/agent`: enrollment, outbox, scheduling decisions against a fake server |
| End to end | `internal/agent/e2e_test.go` (build tag `e2e`), against a real Genroks API, see [testing.md](testing.md) |
| Install scripts | `packaging/test`: the release signature check of `install.sh` and `install.ps1` against shared vectors made with openssl |

The manual plan for real computers is in [testing.md](testing.md).

## Commits and releases

Conventional commit messages (`feat:`, `fix:`, `docs:`, `chore:`), no customer names or private addresses. Releases: [release-and-signing.md](release-and-signing.md). Decisions that change behavior or security get a record in [decisions/](decisions/).
