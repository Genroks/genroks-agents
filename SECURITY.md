# Security policy

The Genroks agent runs on employee computers with administrator rights. We treat it as security-sensitive software.

## Reporting a vulnerability

Please do not open a public issue for a security problem. The dedicated security contact is set up before this repository becomes public (tracked in [docs/progress.md](docs/progress.md)). Until then, report privately to the Genroks maintainers.

## Guarantees a report can be measured against

- The agent only reads. It never changes system settings, installs or removes software, or modifies accounts.
- It listens on no network port and only makes outbound HTTPS requests. It never follows redirects.
- It never runs commands or scripts supplied by the server. There is no command channel in the protocol. External tools come from fixed allowlists with absolute paths, and on Linux and macOS each tool and its directory must be owned by root and not writable by others.
- Every request after enrollment is signed with a device key that never leaves the device (ADR 0006). The server derives the company from the device, never from the request body.
- It never collects passwords, recovery keys, private keys, documents, messages, browsing history, screenshots, keystrokes or usernames ([docs/privacy.md](docs/privacy.md)).
- Enrollment tokens are single use. No organization-wide secret ships in an installer.

A bug that breaks any of these is a security issue, even if it is not exploitable today.
