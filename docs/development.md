# Development

## Prerequisites

- Go (the version in `go.mod`). If it is not on your PATH, install it and add it. On the original author's machine it lives in `~/sdk/go`.
- `make`, `git`.
- No cgo and no system libraries are needed.

## Everyday commands

```sh
make check    # gofmt check, go vet, unit tests
make build    # bin/genroks-agent for this machine
make cross    # six release targets into dist/
./bin/genroks-agent scan    # run all checks locally, print JSON, send nothing
```

## Testing approach

- **Parsers over fixtures.** A collector's parsing logic is a pure function tested against real captured output of the tool (see `disk_encryption_linux_test.go`). No test depends on the real machine.
- **Contract tests.** `internal/protocol` validates every example and every generated report against the JSON Schemas, and checks that invalid reports are rejected.
- **Cross-OS CI.** Tests run on Ubuntu, macOS and Windows runners. Real behavior of BitLocker, FileVault and similar needs real or virtual machines and is verified manually and recorded in [checks.md](checks.md).
- Never write a test that sends data or modifies the machine.

## Adding a collector

See "Adding a check" in [checks.md](checks.md). In short: schema, Go type, collector per OS with a parser test, allowlist entry, docs, changelog, progress.

## Layout notes

- OS specific code uses file name suffixes (`_linux.go`, `_darwin.go`, `_windows.go`) so every target compiles. A collector that is not implemented on an OS must be registered as `Unsupported(...)`, so the check is still reported as unknown instead of silently missing.
- External tools are only started through `internal/runner`. To use a new tool, add it to the platform allowlist with absolute paths.
- Do not log or forward raw tool output or panic text, because they can contain local data.

## Versioning

The build version is set with `-ldflags` (see the Makefile) from `git describe`. The protocol version is separate and lives in the schemas.
