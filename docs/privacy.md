# Privacy and data handling

This page is written so that it can be shown to employees, works councils and data protection officers. It describes what the agent does. It is not legal advice, and lawful basis, retention periods and works council involvement are decided by each employer, with Genroks acting for the employer.

## Purpose

The agent exists to give a company technical evidence that its computers meet its own security policy (disk encryption, screen lock, firewall, protection software, patching). It is not an employee monitoring tool.

## What is collected

| Category | Examples |
|---|---|
| Device identity | Hostname, OS name and version, architecture, serial number and model where readable, a hash of the machine id |
| Security settings | Whether the disk is encrypted, the screen lock timeout, whether a firewall is on, which security products are present and running, whether updates are enabled or pending |
| Agent operation | Agent version, scan times, whether a scan succeeded |

## What is never collected

Passwords, encryption recovery keys, private keys, file contents or names, emails, messages, browser history or content, screenshots, keystrokes, clipboard, location, application usage, or any record of what a person does on the computer. The agent has no code path for these, and the protocol schema rejects unknown fields.

## Where it goes and who can see it

The agent sends the report over HTTPS to Genroks, which stores it for the employer's account. It is visible to the people the employer has given access in Genroks, according to their roles. It is not shared with other customers.

## Frequency

About one scan per day and a small heartbeat every few hours. The agent does not run continuously.

## Retention and removal **(proposed, to be finalized)**

- Reports are kept for the period the employer needs for audit evidence, with a documented maximum.
- When a device is removed or an employee leaves, the employer can revoke the agent in Genroks, after which it can no longer report. Historical audit evidence may be retained according to the employer's policy.
- Uninstalling the agent removes the program, its scheduled tasks and its local state. See [install.md](install.md).

## Transparency for employees

Employers should give employees a plain-language notice that lists the above, before deployment. A template notice will be added to `docs/` before the first release. For corporate and personally owned (BYOD) devices, different policies may be appropriate. Installing software on a device does not by itself make processing lawful. The employer must assess its lawful basis, proportionality and any works council rights.

## Technical safeguards

Read-only operation, no inbound connections, no remote command execution, an allowlist of tools the agent may run, strict schemas with size limits, device-specific revocable credentials, and open source code that can be inspected once the repository is published.
