# Architecture decision records

Each record states the context, the decision, the alternatives and the consequences. Status: **Accepted**, **Proposed** (needs sign-off) or **Superseded**.

| # | Decision | Status |
|---|---|---|
| [0001](0001-separate-repository.md) | The agent lives in its own repository | Accepted |
| [0002](0002-go-native-collectors.md) | Go with native collectors, no osquery in v1 | Accepted |
| [0003](0003-scheduled-execution.md) | The OS starts the agent hourly, the agent decides what is due | Accepted (revised) |
| [0004](0004-apache-2-license.md) | Apache-2.0, public-safe from day one | Accepted |
| [0005](0005-facts-not-verdicts.md) | The agent reports facts, Genroks decides | Accepted |
| [0006](0006-device-identity-and-signed-requests.md) | Device keys and signed requests | Accepted |
| [0007](0007-single-privileged-run.md) | One privileged run reads the signed-in user's settings | Accepted |
| [0008](0008-bootstrap-install.md) | Install through a bootstrap script and the agent's own installer | Accepted |
| [0009](0009-signed-releases.md) | Signed releases: a release key for SHA256SUMS, platform code signing for the programs | Accepted |

For a new decision, copy the structure of an existing record, use the next number and add a row here.
