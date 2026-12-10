# 0003: Scheduled runs, not a resident service

Status: Accepted (2026-12-10)

## Context

The main scan runs about once a day. A resident process would sit in memory the rest of the time, needs supervision and is exactly the kind of background process the product aims to avoid.

## Decision

The operating system's scheduler starts the binary, it does its work and exits: systemd timers on Linux, launchd on macOS, Task Scheduler on Windows. A full scan runs daily with jitter, and a tiny heartbeat runs every few hours. System-wide checks run as root or SYSTEM, user-session checks run as the signed-in user.

## Alternatives

- **Resident service.** Simpler cadence logic and a future path to faster interaction, but it costs idle memory, needs a watchdog and keeps a privileged process alive all day.

## Consequences

- Idle memory and CPU are effectively zero between runs.
- The OS handles reboot and missed runs. We still need catch-up logic and a lock to prevent overlap.
- The server cannot push anything to the device. This is intentional: there is no command channel.
- Per-OS scheduler definitions live in `packaging/`.
