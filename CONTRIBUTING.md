# Contributing

The repository is private for now and will be opened later. Until then only the Genroks team contributes, but everything is written as if it were already public.

## Ground rules

Read [AGENTS.md](AGENTS.md) first. In short:

1. **Read-only.** A collector observes. It never changes the device.
2. **Unknown is not a pass.** If a fact cannot be determined, report `unsupported`, `unavailable`, `permission_denied`, `timeout` or `error`. Never guess.
3. **Facts, not verdicts.** Thresholds and pass or fail live in Genroks.
4. **Public-safe.** No customer names, internal strategy, credentials, tokens or private URLs, including in tests and commit messages.
5. **Protocol first.** A change to what leaves the device starts with the JSON Schema in `protocol/v1` and an example, then the Go types, then the collector.

## Workflow

```sh
make check   # gofmt, go vet for Linux, macOS and Windows, tests
make build   # bin/genroks-agent
make dist    # release files in dist/
```

- Branch from `main`, open a pull request, keep it small.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `chore:`).
- A new or changed collector needs: a parser test over real captured output, the row in [docs/checks.md](docs/checks.md), a changelog line and an update to [docs/progress.md](docs/progress.md).
- Contributions are licensed under Apache-2.0.

## Code from other projects

Do not copy code from projects under copyleft licenses (for example AGPL). Study public documentation and behavior, then write your own implementation.
