# Testing

Three layers: automated tests (every change), a contract test between the agent and the Genroks API, and a manual plan on real Windows, macOS and Linux computers. Checks marked **(verify)** in [checks.md](checks.md) are only confirmed by the manual plan.

## 1. Automated

| What | Command | Covers |
|---|---|---|
| Agent | `make check` | Format, vet for Linux, macOS and Windows, all unit tests: parsers on real tool output, protocol schemas and signature vector, client, outbox, scheduling decisions, installer templates; and the install script signature test below |
| Install scripts | `make test-scripts` (`sh packaging/test/signature_test.sh`); on Windows `packaging/test/signature_test.ps1` | The release signature check of `install.sh` (with every `openssl` found, LibreSSL on macOS) and `install.ps1` (Windows PowerShell 5.1 and PowerShell 7 in CI) against the same vectors from openssl, including malformed signatures; both scripts pin the same key |
| Release files | `make release` | Builds for all six targets, install scripts, SBOM, `SHA256SUMS` (`make dist`: without the SBOM) |
| Genroks API (genroks-v2) | `cd apps/api && npx jest src/endpoint-agent` | Schema validation, signatures, enrollment, replay and clock checks, report ingestion, policy, downloads |
| Contract (both) | `GENROKS_AGENTS_REPO=/path/to/genroks-agents npx jest src/endpoint-agent/agent-interop` in `apps/api` | Starts the real API module on an in-memory store and runs this repository's end-to-end test against it: enroll, scan this machine, signed report, duplicate, heartbeat, unenroll, revoked |

The end-to-end test can also run against any running Genroks API, with a token created in Genroks. It keeps its state in a temporary directory and installs nothing:

```sh
GENROKS_E2E_SERVER=http://127.0.0.1:8800 GENROKS_E2E_TOKEN=gae_... \
  go test -tags e2e -count=1 -run TestEndToEnd -v ./internal/agent
```

## 2. On real computers

Run the parts in order on each test computer. Record results in the table at the end and add findings to [progress.md](progress.md).

### Part A: scan only (nothing installed, nothing sent)

Build or download the release (`make dist VERSION=0.1.0-test`) and copy the file for the computer to it.

```sh
chmod +x genroks-agent-darwin-arm64
sudo ./genroks-agent-darwin-arm64 scan --summary   # plain words, as root like the installed agent
sudo ./genroks-agent-darwin-arm64 scan             # the exact JSON report
./genroks-agent-darwin-arm64 scan --summary        # without rights: some settings cannot be read
```

```powershell
# PowerShell "Run as administrator"
.\genroks-agent-windows-amd64.exe scan --summary
.\genroks-agent-windows-amd64.exe scan
```

For every check, compare the reported value with the ground truth:

| Check | Windows | macOS | Linux (Ubuntu) |
|---|---|---|---|
| disk_encryption | `Get-BitLockerVolume` (Protection status, Volume status) | `fdesetup status`; System Settings, Privacy & Security, FileVault | `lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINTS` (a `crypt` device under `/`) |
| screen_lock | Settings, Personalization, Lock screen, Screen saver (wait time, "On resume, display logon screen"); policy: `reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System /v InactivityTimeoutSecs` | System Settings, Lock Screen (screen saver, display off, "Require password after...") | `gsettings get org.gnome.desktop.session idle-delay`, `gsettings get org.gnome.desktop.screensaver lock-enabled`, `lock-delay` |
| firewall | `Get-NetFirewallProfile \| Select Name, Enabled` | System Settings, Network, Firewall; `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` | `sudo ufw status` (or `firewall-cmd --state`) |
| endpoint_protection | Windows Security app; `Get-MpComputerStatus \| Select AMRunningMode, RealTimeProtectionEnabled, AntivirusSignatureAge` | XProtect is always present; any installed antivirus or EDR | installed antivirus or EDR, if any |
| os_updates | Settings, Windows Update (paused?); `Get-Service wuauserv` | System Settings, General, Software Update, Automatic updates (each switch) | `apt-config dump \| grep -E 'Update-Package-Lists\|Unattended-Upgrade'`; `ls /var/run/reboot-required` |
| device facts | Settings, System, About (name, edition, version, build) | About This Mac | `hostnamectl` |

Also confirm: the scan finishes in seconds, prints no personal data beyond the device facts, and every observation that is not `collected` has a sensible status.

### Part B: change a setting, scan again

Reversible changes, made by the tester (the agent never changes anything). Undo each one afterwards.

| OS | Change | Expect |
|---|---|---|
| all | Turn the firewall off | `firewall` `enabled: false` |
| all | Set the screen to lock after 30 minutes | `screen_lock` `timeout_seconds` about 1800; Genroks: "locks after more than 15 minutes" |
| Windows | Pause updates for a week | `os_updates` `auto_updates_enabled: false` |
| macOS | Switch off "Install macOS updates" | `os_updates` `auto_updates_enabled: false` |
| Linux GNOME | `gsettings set org.gnome.desktop.session idle-delay 0` | `screen_lock` `enabled: false` |

### Part C: install against a Genroks test server

Setup, once, on the machine that runs Genroks (see [install.md](install.md#test-against-a-local-genroks-server)):

1. Apply the database migration for the endpoint agent and start the API with `AGENT_DIST_DIR` (the `dist/` folder) and `AGENT_PUBLIC_API_URL=http://<LAN address>:8800`, and the web app.
2. Check from a test computer: `curl http://<LAN address>:8800/agent/v1/download/VERSION` prints the version.

On each test computer:

1. In Genroks, **Endpoint agents**, **Install agent**, pick the person who uses the computer, choose the operating system and follow the steps. Keep the dialog open.
2. Expect in the terminal: the banner, then "Downloaded and verified" (for an unsigned build followed by "Unsigned release: only the SHA-256 checksum was checked"), "Connected to Genroks", "Installed, checks once a day", "First check sent to Genroks" and the five settings Genroks received. Expect in the dialog: "connected", then the first check with the same five settings.
3. In Genroks, **Endpoint agents**: the computer is listed with its five settings, owned by the chosen person; its panel shows the facts, reasons for anything unknown or not in place, the A.8.1 status and the first check in the history. Compare with Part A. In Assets the computer has the **Agent** label.
4. Schedule: `systemctl list-timers genroks-agent.timer` (Linux), `sudo launchctl print system/com.genroks.agent` (macOS), `schtasks /Query /TN "\Genroks\Genroks Agent" /V /FO LIST` (Windows).
5. Scheduled context. The first scan ran from your terminal; later scans run under the OS scheduler (sandboxed systemd service, launchd daemon, Task Scheduler as SYSTEM), which can see the signed-in user's settings differently. Trigger a scheduled run (`sudo systemctl start genroks-agent.service`, `sudo launchctl kickstart -k system/com.genroks.agent`, `schtasks /Run /TN "\Genroks\Genroks Agent"`) and check `agent.log` for a clean run. On Linux, also scan once inside the same sandbox: `sudo systemd-run --pipe --wait -p ProtectHome=read-only -p ProtectSystem=full -p PrivateTmp=yes -p NoNewPrivileges=yes /usr/local/bin/genroks-agent scan`. On all systems, compare the next daily report (time in `status`) with Part A, especially the screen lock.
6. `genroks-agent status` (as administrator): connected, last scan, next scan within about a day, nothing waiting.
7. In the computer's panel, approve an exception for a setting that is not in place, with a reason: the panel shows who approved it and when. Run `genroks-agent run --scan-now`: the exception stays.
8. Leave the computer on for a few hours: `agent.log` shows hourly runs and no repeated scan before the next one is due.
9. Network off, `run --scan-now`: the report waits (`status`); network on, next run sends it.
10. Revoke the agent in Genroks, then `run --scan-now`: Genroks refuses the report, the log says revoked, `status` shows it, later runs stay idle.
11. Install again with a new command and `--reenroll`: the same asset is used, no duplicate.
12. `genroks-agent uninstall`: schedule, program and data are gone; in Genroks the computer has no Agent label any more and keeps its history.

### What to record

One row per check per computer:

| Computer (OS, version, processor) | Check | Status and value reported | Ground truth | Match | Notes |
|---|---|---|---|---|---|
| | | | | | |

Plus: install and uninstall clean (yes or no), time per scan, anything a user would find confusing.

A check whose value matches the ground truth on a real computer is no longer **(verify)**: update [checks.md](checks.md). A mismatch becomes a parser test with the real tool output, then a fix.
