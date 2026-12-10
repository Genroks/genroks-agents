# Contributing

The repository is private for now and will be opened later. Until then only the Genroks team contributes, but everything is written as if it were already public.

## Ground rules

1. **Read-only.** A collector observes. It never changes the device. See [AGENTS.md](AGENTS.md) for the full list of hard rules.
2. **Unknown is not a pass.** If a check cannot be determined, report `unsupported`, `error`, `timeout` or `permission_denied`. Never guess.
3. **Facts, not verdicts.** The agent reports what it saw. Thresholds and pass or fail live in the Genroks backend.
4. **Public-safe.** No customer names, internal strategy, credentials, tokens or private URLs in code, docs, tests or commit messages.
5. **Protocol first.** A change to what leaves the device starts with the JSON Schema in `protocol/v1` and an example, then the Go types, then the collector.

## Workflow

```sh
make check      # format check, go vet, tests
make build      # bin/genroks-agent
make cross      # build all six release targets
```

- Branch from `main`, open a pull request, keep it small.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `chore:`).
- Every new collector needs: a parser unit test with real captured output, a row in [docs/checks.md](docs/checks.md), a changelog line, and an update to [docs/progress.md](docs/progress.md).
- By contributing you agree your contribution is licensed under Apache-2.0.

## Code from other projects

Do not copy code from projects under copyleft licenses (for example AGPL). You may study public documentation and behavior, then write your own implementation.
