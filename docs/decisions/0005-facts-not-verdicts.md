# 0005: The agent reports facts, the backend decides

Status: Accepted (2026-12-10)

## Context

Different organizations and frameworks need different thresholds (for example screen lock after 300 or 600 seconds). Hard-coding verdicts in the agent would force an agent release for every policy change and would duplicate compliance logic.

## Decision

The agent reports observed facts with a status. Pass or fail, thresholds, scope (which devices count) and framework mapping live in Genroks. Unknown results are first class and never counted as passed.

## Consequences

- Report values are plain facts (for example `timeout_seconds: 600`, `protection: "suspended"`).
- Policy changes need no agent update.
- The protocol must be explicit about nulls and unsupported results, so the backend can show collection gaps.
- A single raw observation can serve several evidence requirements without re-collecting.
