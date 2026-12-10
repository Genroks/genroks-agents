# 0004: Apache-2.0, public-safe from day one

Status: Accepted (2026-12-10)

## Context

The repository will be made public later, so customers, auditors and employees (and works councils) can verify what the agent collects. The license must fit that.

## Decision

License the agent and the protocol under Apache License 2.0. Keep the repository free of customer names, internal strategy, credentials and private URLs from the first commit. Internal planning stays in the private platform repository.

## Alternatives

- **MIT.** Simpler, but no explicit patent grant.
- **AGPL-3.0.** Strong copyleft, but blocks some customers from running or redistributing the agent.

## Consequences

- Dependencies must be compatible with Apache-2.0. Do not copy code from copyleft projects (for example the AGPL `compai` reference). Study public behavior and write our own.
- The Genroks name and logo are not licensed by Apache-2.0. A trademark note is to be added before publishing.
- Before going public: security contact, contribution policy, history review for leaked data. Tracked in [progress.md](../progress.md).
