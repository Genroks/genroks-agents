# Architecture decision records

Each record states the context, the decision, the alternatives and the consequences. Status values: **Accepted**, **Proposed** (needs sign-off), **Superseded**.

| # | Decision | Status |
|---|---|---|
| [0001](0001-separate-repository.md) | Agent lives in its own repository | Accepted |
| [0002](0002-go-native-collectors.md) | Go with native collectors, no osquery in v1 | Accepted |
| [0003](0003-scheduled-execution.md) | Scheduled runs, not a resident service | Accepted |
| [0004](0004-apache-2-license.md) | Apache-2.0, public-safe from day one | Accepted |
| [0005](0005-facts-not-verdicts.md) | The agent reports facts, the backend decides | Accepted |
| [0006](0006-device-identity-and-signed-requests.md) | Device keys and signed requests | Proposed |

Add a new record for every significant decision: copy the structure of an existing one, use the next number, and add a row here.
