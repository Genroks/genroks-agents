package install

import (
	"bytes"
	"text/template"
	"unicode/utf16"
)

// The scheduler definitions. Templates take the installed program path.

// systemdService runs one agent pass and exits. The sandboxing settings
// keep the agent read-only outside its own state directory.
const systemdService = `[Unit]
Description=Genroks endpoint agent (read-only security checks)
Documentation=https://github.com/Genroks/genroks-agents
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart={{.Binary}} run
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=15min
MemoryMax=256M
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=read-only
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectHostname=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
`

// systemdTimer starts the agent hourly. The agent decides itself whether a
// scan or a heartbeat is due, so most runs end within milliseconds.
const systemdTimer = `[Unit]
Description=Run the Genroks endpoint agent every hour

[Timer]
OnBootSec=5min
OnCalendar=hourly
RandomizedDelaySec=15min
Persistent=true
AccuracySec=1min

[Install]
WantedBy=timers.target
`

const launchdLabel = "com.genroks.agent"

// launchdPlist runs the agent at boot and hourly. launchd runs a missed
// interval once after the Mac wakes up.
const launchdPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + launchdLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>{{.Binary}}</string>
		<string>run</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>StartInterval</key>
	<integer>3600</integer>
	<key>ProcessType</key>
	<string>Background</string>
	<key>LowPriorityIO</key>
	<true/>
	<key>Nice</key>
	<integer>10</integer>
	<key>StandardErrorPath</key>
	<string>{{.LogDir}}/agent.stderr.log</string>
</dict>
</plist>
`

const taskName = `\Genroks\Genroks Agent`

// taskXML runs the agent as SYSTEM five minutes after boot and every hour,
// on battery too, never twice at the same time, for at most ten minutes.
const taskXML = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Genroks</Author>
    <Description>Genroks endpoint agent: read-only security checks for compliance.</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT5M</Delay>
    </BootTrigger>
    <TimeTrigger>
      <Enabled>true</Enabled>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <RandomDelay>PT15M</RandomDelay>
      <Repetition>
        <Interval>PT1H</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="System">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="System">
    <Exec>
      <Command>"{{.Binary}}"</Command>
      <Arguments>run</Arguments>
    </Exec>
  </Actions>
</Task>
`

type templateData struct {
	Binary string
	LogDir string
}

func render(tmpl string, d templateData) ([]byte, error) {
	t, err := template.New("unit").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, d); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// utf16LE encodes text as UTF-16 little endian with a byte order mark, the
// encoding schtasks expects for task XML files.
func utf16LE(s string) []byte {
	codes := utf16.Encode([]rune(s))
	out := make([]byte, 2, 2+2*len(codes))
	out[0], out[1] = 0xFF, 0xFE
	for _, c := range codes {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}
