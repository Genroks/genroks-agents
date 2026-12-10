# 0007: One privileged run reads the signed-in user's settings

Status: Accepted (2026-12-10)

## Context

Most checks read system-wide state that needs administrator rights (disk encryption, firewall). The screen lock, however, is a setting of the signed-in user's session. A first design ran a second, unprivileged copy of the agent in the user's session that sent its own report. Review found two problems:

1. That copy cannot read the device key, which is readable by root only, so it could not sign its reports.
2. A user who controls that process could send any screen lock value they like.

## Decision

A single run as root (Linux, macOS) or SYSTEM (Windows) finds the person signed in at the screen and reads their settings directly:

| OS | Who is signed in | How the setting is read |
|---|---|---|
| Linux | systemd-logind: the active, local, graphical session | GNOME: `gsettings` run as that user. KDE: the user's `kscreenlockerrc` file |
| macOS | owner of `/dev/console` | `sysadminctl -screenLock status` and `defaults -currentHost` inside the user's session (`launchctl asuser` with `sudo -u`), `pmset` for display sleep |
| Windows | the active console session's user token | the user's loaded registry hive under `HKEY_USERS`, plus machine policy |

When nobody is signed in, the screen lock is reported as `unavailable` with reason `no_user_session`, and the scheduler waits up to 12 hours for a signed-in user (ADR 0003). The user's name is used locally only and never sent.

## Consequences

- One process, one key, one report per scan.
- The value cannot be forged by the user without administrator rights.
- Running a tool as the user is limited to two fixed, read-only commands per OS, built into the agent.
