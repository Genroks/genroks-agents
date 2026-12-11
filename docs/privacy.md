# Privacy and data handling

Written so it can be shown to employees, works councils and data protection officers. It describes what the agent does. It is not legal advice: lawful basis, retention and works council involvement are the employer's decisions, with Genroks processing data on the employer's behalf.

## Purpose

The agent gives a company technical evidence that its computers meet its own security policy: disk encryption, screen lock, firewall, protection software and updates. It is not a tool to monitor people.

## What is sent to Genroks

| Category | Exactly |
|---|---|
| Device identity | Hostname; OS name, version and build; processor architecture; manufacturer and model; hardware serial number when readable; a one-way hash of the operating system's machine id |
| Security settings | Disk encrypted or not; screen lock on or off, after how many seconds, password or not; firewall on or off; which known security products are present and running; whether automatic updates are on, how many updates wait, whether a restart is pending, when updates were last checked and installed |
| Agent operation | Agent version, scan times, whether each check succeeded, waiting report count |

The full message format is public: [protocol.md](protocol.md). Messages are validated against strict schemas that reject any field not listed there.

## What is never collected or sent

Passwords, encryption recovery keys, private keys, file contents or file names, emails, messages, browser history, screenshots, keystrokes, clipboard, location, the list of installed apps or running programs, usernames, or anything about what a person does on the computer.

## What is read on the device and not sent

To answer the questions above, the agent reads some things locally and keeps only the answer:

- **Who is signed in at the screen**, to read that person's screen lock setting. The name stays on the device.
- **Names of running programs**, compared in memory with a fixed list of security products. Only matches are reported. The list is never stored or sent.
- **Disk layout and package lists**, to tell whether disks are encrypted and how many updates wait.

## Frequency and footprint

About one scan per day and a short heartbeat every few hours. The program is started by the operating system and exits after a few seconds. It runs no background process, opens no network port and accepts no commands.

## Where data goes and who sees it

Over HTTPS to the employer's Genroks account. Visible to people the employer has given access in Genroks, according to their roles. Not shared with other customers.

## Retention and removal (to be finalized)

- Device reports are kept as long as the employer needs them as audit evidence, with a documented maximum.
- When a device is retired or an employee leaves, an administrator revokes the device in Genroks; the agent then stops sending.
- `genroks-agent uninstall` removes the program, its schedule, its key and all local data, and tells Genroks the device was removed.

## Transparency for employees

Employers should tell employees, before installation, what is listed above. Genroks offers a short note to share (Endpoint agents, How it works, "Tell your team"), and anyone can see in plain words what the agent reports for their computer with `genroks-agent scan --summary`. Corporate and personally owned (BYOD) devices may call for different policies, and installing software alone does not make processing lawful: the employer assesses lawful basis, proportionality and any works council rights.

## Technical safeguards

Read-only operation, outbound HTTPS only, no command channel, allowlisted tools, strict schemas with size limits, signed requests with a device key that never leaves the computer, revocable devices, and source code that can be inspected once the repository is public.
