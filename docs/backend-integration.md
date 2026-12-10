# Backend integration

How Genroks consumes what the agent sends. The detailed implementation plan lives with the platform. This page keeps the contract and principles that the agent depends on, so it stays valid when the repository is public.

## Principle: one more evidence source

The agent is an additional source of technical evidence, next to manual uploads, cloud integrations and platform modules. It does not create a new evidence module and does not add mandatory requirements by itself.

```mermaid
flowchart LR
  AG["Agent report"] --> ING["Ingestion: authenticate, validate, store"]
  ING --> TEST["Device-level results per check"]
  TEST --> ORG["Organization-level test results"]
  ORG --> EVID["Existing evidence requirements"]
  ING --> ASSET["Computers (Assets)"]
  ASSET --> PEOPLE["Employee (Team)"]
  ORG --> ACT["Action Plan and notifications"]
```

## Mapping to existing Genroks concepts

| Agent concept | Genroks concept |
|---|---|
| Enrolled device | A computer in the asset inventory, matched by serial number or hashed machine id before a new one is created |
| Device owner | An employee on the Team page |
| Check observation | One result per device inside a check run of an endpoint source |
| One check, many requirements | One reusable test mapped to several evidence requirements and frameworks. Collected once, evaluated per scope |
| Thresholds (for example screen lock seconds) | Company policy in Genroks |
| Failed device | A finding and an Action Plan task, deduplicated across scans |
| Agent online or overdue | Agent health, separate from compliance results |

## Rules the backend must keep

1. **Unknown is not a pass.** `unsupported`, `error`, `timeout` and `permission_denied` are collection gaps and stay visible.
2. **Coverage is explicit.** "12 of 20 devices report" is not "100% compliant". The denominator comes from the asset inventory.
3. **Freshness.** A result older than the freshness window is stale and must not be shown as current evidence.
4. **Offline is not insecure.** A silent agent changes agent health, not the security result, but old data stops counting as fresh.
5. **One failed device stays visible** in the organization-level result.
6. **Manual evidence stays a valid path.** Companies without agents are not penalized.
7. **Tenant isolation.** The company is derived from the authenticated device record, never from the request body.
8. **Manual acceptance never rewrites a technical failure.** It is a separate recorded decision.

## Open items on the platform side

Tracked in [progress.md](progress.md): which asset source and off-premises rule apply to agent-reported computers, how evidence fulfillment rules combine agent tests with other sources, retention of device reports, and the exact enrollment screens.
