# Security policy

The Genroks agent runs on employee computers, sometimes with elevated rights. We treat it as security-sensitive software.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

The dedicated security contact is not set up yet. It is tracked as an open item in [docs/progress.md](docs/progress.md) and must be in place before this repository becomes public. Until then, report privately to the Genroks maintainers.

## Design guarantees that a report can be measured against

- The agent only reads. It never changes system settings, installs or removes software, or modifies accounts.
- It listens on no network ports.
- It never executes commands or scripts supplied by the cloud. Every external tool it calls is on a fixed allowlist with absolute paths (see `internal/runner`).
- It never collects passwords, recovery keys, private keys, documents, messages, browsing history, screenshots or keystrokes. See [docs/privacy.md](docs/privacy.md).
- Credentials are device-specific and revocable. No organization-wide secret is shipped in an installer.

A bug that breaks any of these is a security issue, even if it is not exploitable today.
