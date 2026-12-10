# 0002: Go with native collectors, no osquery in v1

Status: Accepted (2026-12-10)

## Context

The agent needs low resource use, easy cross-compilation for Windows, macOS and Linux, simple packaging and a small, auditable code base. Some competitors build on osquery, others write their own agents.

## Decision

Write the agent in Go and implement each check with a small native collector: it reads operating system state directly (files, registry, system calls) or runs one of a few allowlisted read-only tools. Do not embed or require osquery in v1.

## Alternatives

| Option | Why not for v1 |
|---|---|
| osquery | A second large program to ship, sign and patch, more surface area and privileges, and far more tables than the handful of facts we need. |
| Rust | Smaller and faster, but slower to develop, and the Windows and macOS system APIs take more effort. The gain does not matter at one scan per day. |
| Go plus osquery | Possible later if the check list outgrows native collectors. The collector interface allows an osquery-backed collector without changing the protocol. |
| Electron | Heavy and needs a user interface we do not want. |

## Consequences

- One static program of about 3 MB per target, built without cgo, so it cross-compiles from any machine.
- Each OS-specific collector is ours to write and maintain. Parsing is kept in OS-agnostic files so it is tested everywhere.
- On Windows the collectors read CIM and COM through fixed PowerShell scripts that print JSON. A native WMI binding is a later optimization.
- Revisit if the native collectors become too costly to maintain for the v2 check list.
