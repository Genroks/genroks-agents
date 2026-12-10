# 0003: The OS starts the agent hourly, the agent decides what is due

Status: Accepted (2026-12-10, revised the same day)

## Context

The main scan runs about once a day. A resident process would sit in memory the rest of the time and is the kind of background process the product aims to avoid. A plain daily timer, on the other hand, often fires while a laptop sleeps or nobody is signed in, and some checks (screen lock) can only be read while someone is signed in.

## Decision

The operating system starts `genroks-agent run` about once an hour: a systemd timer on Linux, a launchd daemon on macOS, a Task Scheduler task on Windows, each also shortly after boot. Each run takes a lock and decides for itself:

1. Send reports waiting in the outbox.
2. Scan when the scan is due. The interval comes from Genroks (bounded to 6 hours to 7 days, default 24 hours) plus up to one hour of random jitter. A due scan waits for a signed-in user for at most 12 hours.
3. Send a heartbeat when the agent has not talked to Genroks for the heartbeat interval (default 4 hours).
4. Exit.

Most runs end within milliseconds.

## Alternatives

- **Resident service.** Simpler timing, but costs memory all day, needs a watchdog and keeps a privileged process alive.
- **Daily timer.** Fewer process starts, but misses sleeping laptops and signed-out sessions, so the screen lock would often be unknown.

## Consequences

- Nothing stays in memory between runs.
- The OS handles reboots, sleep and missed runs. The state file and the lock make runs idempotent.
- The server cannot push anything to the device. This is intentional: there is no command channel.
