# 0001: The agent lives in its own repository

Status: Accepted (2026-12-10)

## Context

The Genroks platform is a private TypeScript monorepo that deploys continuously. The agent runs on employee laptops, is built per operating system, must be signed and notarized, and will be published later so customers and employees can inspect it.

## Decision

The agent, its wire protocol (JSON Schemas and examples), packaging and release tooling live in `genroks-agents`. All server-side work (enrollment, ingestion, Assets, People, evidence, UI) stays in the platform repository, as one more integration source.

## Alternatives

- **A new app inside the platform monorepo.** One pull request could change collector and backend together. Rejected: different toolchain (Go versus Node), different release cadence (devices update slowly, the API deploys constantly), and the platform repository cannot be opened later.
- **Two repositories with shared code.** There is no shared code between Go and TypeScript. The shared contract is the JSON Schema.

## Consequences

- The protocol schemas in this repository are the single source of truth. The platform keeps a pinned copy and tests against the same examples.
- The API must accept several agent versions at once, so the protocol is versioned and additive.
- Internal strategy and customer information must never be committed here.
