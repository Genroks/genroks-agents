# 0002: Go with native collectors, no osquery in v1

Status: Accepted (2026-12-10)

## Context

The agent needs low resource use, easy cross-compilation for Windows, macOS and Linux, simple packaging, and a small, auditable code base. Competitors use osquery (Drata, Kolide) or custom agents.

## Decision

Write the agent in Go and implement each check with a small native collector (reading OS state directly or calling a short allowlist of read-only tools). Do not embed or require osquery in v1.

## Alternatives

| Option | Why not (for v1) |
|---|---|
| osquery based | A second large binary and process to ship, sign and patch, more privileges and surface area, and its table coverage is broader than the handful of facts we need. |
| Rust | Smaller and faster, but slower to develop, and Windows and macOS system APIs need more effort. The gain does not matter at one scan per day. |
| Hybrid Go plus osquery | Reasonable later if check coverage grows beyond what native collectors can cover. Keep the collector interface so an osquery-backed collector could be added without changing the protocol. |
| Electron | Heavy, needs a UI we do not want. |

## Consequences

- A static binary of a few MB per target (measured: about 3 MB stripped for the current skeleton).
- Each OS-specific collector is written and tested by us. Coverage grows check by check.
- Revisit this decision if native collectors prove too costly to maintain for the v2 check set.
