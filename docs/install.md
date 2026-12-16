# Installing, updating and removing

The agent installs with one command that an administrator copies from Genroks. It needs administrator rights once, during installation. After that the operating system starts it every hour; it checks the computer about once a day and reports to Genroks over HTTPS.

## Requirements

| | Windows | macOS | Linux |
|---|---|---|---|
| Versions | Windows 10 and 11 | macOS versions supported by Apple | systemd-based distributions; all checks on Debian and Ubuntu |
| Processors | x64, ARM64 | Apple silicon, Intel | x86-64, ARM64 |
| Rights to install | PowerShell "Run as administrator" | `sudo` | `sudo` |
| Tools | Windows PowerShell 5.1 or later; .NET Framework 4.7 or later to check signed releases | built in | `curl`; `openssl` to check signed releases |
| Network | Outbound HTTPS to the Genroks API, no inbound ports. Proxies: only `HTTPS_PROXY` in the agent's environment for now, not system proxy settings. | same | same |

## Install

1. In Genroks, open **Endpoint agents** (or **Assets**) and choose **Install agent** (company administrators). For a computer already listed under "Laptops and desktops without an agent", choose **Install** next to it, so the agent reports for that asset.
2. Optionally pick the employee who uses the computer: they become its owner if it has none.
3. Pick the operating system, follow the three steps shown and run the command on the computer. The dialog waits for the computer, confirms when it connects and shows its first check.

```sh
# macOS and Linux, in Terminal
curl -fsSL https://<server>/agent/v1/install.sh | sudo sh -s -- --server https://<server> --token gae_...
```

```powershell
# Windows, in PowerShell opened with "Run as administrator"
& ([scriptblock]::Create((irm https://<server>/agent/v1/install.ps1))) -Server https://<server> -Token gae_...
```

Each command contains a one-time token: it works on one computer, once, for 7 days. Create a new command for every computer.

What the command does:

1. Downloads the agent for the operating system and processor from the Genroks server and refuses it unless its SHA-256 checksum matches the published `SHA256SUMS`. For a signed release it first checks the signature of `SHA256SUMS` with the release key pinned in the script and stops if the signature does not verify. For an unsigned release it says so: "Unsigned release: only the SHA-256 checksum was checked" ([release-and-signing.md](release-and-signing.md)).
2. Runs `genroks-agent install`, which
   - creates a key pair for this computer (the private key never leaves it) and enrolls with the token,
   - copies the program to its fixed location,
   - runs the first check and sends the report,
   - registers the hourly schedule.

The computer then appears in Genroks under **Endpoint agents** and in Assets ("Laptops & Desktops", with an **Agent** label). An install command created for a listed computer uses that asset; otherwise a computer already in the inventory with the same serial number is used.

In the terminal, the installer shows each step and then exactly what Genroks received:

```text
  ◆ Genroks Agent
    Read-only security checks for Genroks

  ✓ Downloaded and verified            macOS, Apple silicon, SHA-256 checked
  ! Unsigned release: only the SHA-256 checksum was checked
  ✓ Connected to Genroks               device cm0example0device0id0000
  ✓ Installed, checks once a day       /usr/local/bin/genroks-agent
  ✓ First check sent to Genroks        5 of 5 settings read

  What Genroks received
    Disk encryption       Encrypted with FileVault
    Screen lock           Locks after 5 min, password 5 s later
    Firewall              On (macOS)
    Malware protection    XProtect (built in)
    Automatic updates     Automatic

  Genroks compares these settings with your company's requirements.

  All set. This computer is checked once a day, nothing else to do.
  The agent only reads settings: it changes nothing and has no window.

  Status      sudo genroks-agent status
  See a check sudo genroks-agent scan --summary
  Remove      sudo genroks-agent uninstall
```

Colors and symbols appear only in a terminal; piped output and logs stay plain text. `NO_COLOR=1` turns colors off. A signed release shows "signature and SHA-256 checked" instead, without the notice.

### Where it lives

| | Program | Configuration, key, state, waiting reports | Log | Schedule |
|---|---|---|---|---|
| Windows | `C:\Program Files\Genroks\Agent\genroks-agent.exe` | `C:\ProgramData\Genroks\Agent` (SYSTEM and Administrators only) | `...\Agent\logs\agent.log` | Task Scheduler: `\Genroks\Genroks Agent`, hourly, as SYSTEM |
| macOS | `/usr/local/bin/genroks-agent` | `/Library/Application Support/Genroks/Agent` (root only) | `/Library/Logs/Genroks/agent.log` | LaunchDaemon `com.genroks.agent`, hourly |
| Linux | `/usr/local/bin/genroks-agent` | `/var/lib/genroks-agent` (root only) | `/var/lib/genroks-agent/logs/agent.log` | systemd `genroks-agent.timer`, hourly |

## Check that it works

```sh
sudo genroks-agent status          # macOS, Linux
sudo genroks-agent run --scan-now  # check and report now instead of waiting
```

```powershell
# PowerShell "Run as administrator"
& "C:\Program Files\Genroks\Agent\genroks-agent.exe" status
& "C:\Program Files\Genroks\Agent\genroks-agent.exe" run --scan-now
```

`status` shows the connection, the last and next check, reports waiting to be sent and the last problem. `genroks-agent scan --summary` (no installation needed) shows in plain words what the agent reports for this computer, without sending anything; `genroks-agent scan` prints the exact report as JSON.

## Install from a file

For computers that cannot download from the Genroks server, copy the agent file to the computer and pass it to the install script, or run it directly:

```sh
sudo sh install.sh --server https://<server> --token gae_... --binary ./genroks-agent-darwin-arm64
sudo ./genroks-agent-linux-amd64 install --server https://<server> --token gae_...
```

```powershell
.\install.ps1 -Server https://<server> -Token gae_... -Binary .\genroks-agent-windows-amd64.exe
```

Check the file against `SHA256SUMS` from the same release first, and `SHA256SUMS` against its signature when the release is signed ([release-and-signing.md](release-and-signing.md#verify-a-release-by-hand)).

## Update

Run the install command again. On a computer that is already connected, it replaces the program and the schedule and keeps the connection (the token is not used). The agent never updates itself, and Genroks cannot make it download or run anything. Genroks shows the agent version of every computer, and a newer release is noted in the agent's log.

## Connect again

`--reenroll` (`-Reenroll` on Windows) replaces the existing connection with a new token. Needed after the computer was revoked in Genroks, or to move it to another company.

## Remove

```sh
sudo genroks-agent uninstall
```

```powershell
& "C:\Program Files\Genroks\Agent\genroks-agent.exe" uninstall
```

This tells Genroks the agent was removed (best effort), then deletes the schedule, the program and all local data. In Genroks the computer stays in the inventory, with its history; it simply stops being reported. A lost or sold computer can instead be revoked in Genroks (asset, **Revoke agent**): the agent there stops reporting at its next run.

## Test against a local Genroks server

For testing on a local network, the Genroks API can serve the release files itself, over plain http.

1. Build a release: `make dist VERSION=0.1.0-test` (in this repository).
2. Start the Genroks API with
   - `AGENT_DIST_DIR=/path/to/genroks-agents/dist`
   - `AGENT_PUBLIC_API_URL=http://<this machine's LAN address>:8800`
3. Create the install command in Genroks as usual. Because the address uses http, the command includes `--allow-insecure-http` (`-AllowInsecureHttp`), which the agent otherwise refuses. Never use this outside a test network.
4. Make sure the test computers can reach port 8800 (local firewall).

[testing.md](testing.md) has the full test plan for Windows, macOS and Linux.

## Troubleshooting

| Message or symptom | Meaning and fix |
|---|---|
| "did not accept the enrollment token" | The token is wrong, expired (7 days) or already used. Create a new command in Genroks. |
| "the server address must use https" | The command was edited, or a test server uses http without `--allow-insecure-http`. |
| "needs administrator rights" | Run with `sudo`, or from PowerShell opened with "Run as administrator". |
| "Unsigned release: only the SHA-256 checksum was checked" | The release has no signature yet (test and development releases). The checksum guards against damaged downloads, not against changed files. |
| "the release signature does not match SHA256SUMS" | The checksums are not the ones the release key signed: the download was changed, or mixed files from two releases. Nothing was installed. Try again later; report it if it repeats. |
| "could not download the release signature" | The server answered with an error instead of the signature or "not found". Check the network or proxy and run the command again. |
| "openssl is needed to check the release signature" | Linux without the `openssl` command: install it (`sudo apt-get install openssl` or `sudo dnf install openssl`) and run the command again. |
| Report waiting, "will retry" in `status` | Genroks could not be reached. Reports wait in the outbox (up to 10) and are sent at the next hourly run. Behind a proxy, set `HTTPS_PROXY` for the agent's schedule. |
| "device clock differs" | The computer's clock is more than 5 minutes off. The agent corrects for this automatically once; fix the clock if it repeats. |
| "this device was revoked" | Revoked in Genroks. Reconnect with a new command and `--reenroll`, or uninstall. |
| Screen lock "nobody was signed in" | The check reads the signed-in user's settings. A due scan waits up to 12 hours for someone to sign in. |
| Antivirus flags the program | Test builds are not code signed yet ([release-and-signing.md](release-and-signing.md)). |

The log (`agent.log`, see above) records each run, without any collected values.
