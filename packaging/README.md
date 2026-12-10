# Packaging

Planned. Per-OS service definitions and installer sources will live here:

| Directory | Contents |
|---|---|
| `linux/` | systemd service and timer units for the system and user contexts, deb and rpm build files |
| `macos/` | launchd plists for the daemon and the agent, pkg build and notarization scripts |
| `windows/` | Task Scheduler definitions, MSI (WiX) sources |

See [docs/install.md](../docs/install.md) for the intended experience and [docs/release-and-signing.md](../docs/release-and-signing.md) for signing.
