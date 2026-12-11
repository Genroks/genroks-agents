<#
.SYNOPSIS
Installs the Genroks agent on Windows.

.DESCRIPTION
Downloads the agent for this computer from the Genroks server, checks its
SHA-256 checksum and runs "genroks-agent install", which connects the computer
to Genroks and schedules a daily check. Run it from PowerShell opened with
"Run as administrator":

  & ([scriptblock]::Create((irm https://<server>/agent/v1/install.ps1))) -Server https://<server> -Token gae_...

The agent only reads security settings: https://github.com/Genroks/genroks-agents
#>
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [Parameter(Mandatory = $true)][string]$Token,
    [string]$Binary,
    [switch]$AllowInsecureHttp,
    [switch]$Reenroll
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Same look as the agent. Symbols every console font has (Windows Terminal: full Unicode).
$check = if ($env:WT_SESSION) { [string][char]0x2713 } else { [string][char]0x221A }
$mark = if ($env:WT_SESSION) { [string][char]0x25C6 } else { [string][char]0x25A0 }
if (-not $Binary) {
    Write-Host ''
    Write-Host "  $mark Genroks Agent" -ForegroundColor Cyan
    Write-Host '    Read-only security checks for Genroks' -ForegroundColor DarkGray
    Write-Host ''
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'genroks install: administrator rights needed. Open PowerShell with "Run as administrator" and run the command again.'
}

$Server = $Server.Trim().TrimEnd('/')
if ($Server -notmatch '^https://') {
    if (-not ($AllowInsecureHttp -and $Server -match '^http://')) {
        throw 'genroks install: the server address must start with https://'
    }
}

$arch = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
switch ($arch) {
    'AMD64' { $goArch = 'amd64' }
    'ARM64' { $goArch = 'arm64' }
    default { throw "genroks install: unsupported processor $arch" }
}

$name = "genroks-agent-windows-$goArch.exe"
$work = Join-Path ([IO.Path]::GetTempPath()) ('genroks-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $exe = Join-Path $work 'genroks-agent.exe'
    if ($Binary) {
        Copy-Item -LiteralPath $Binary -Destination $exe
    }
    else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $platform = if ($goArch -eq 'arm64') { 'Windows, ARM64' } else { 'Windows, x64' }
        Write-Host "  Downloading the agent for $platform..." -ForegroundColor DarkGray
        Invoke-WebRequest -UseBasicParsing -Uri "$Server/agent/v1/download/$name" -OutFile $exe
        # Saved to a file: a release host may serve it as binary, which .Content would not decode.
        $sumsFile = Join-Path $work 'SHA256SUMS'
        Invoke-WebRequest -UseBasicParsing -Uri "$Server/agent/v1/download/SHA256SUMS" -OutFile $sumsFile
        $sums = Get-Content -Raw -LiteralPath $sumsFile
        $expected = $null
        foreach ($line in ($sums -split "`n")) {
            $parts = $line.Trim() -split '\s+'
            if ($parts.Count -eq 2 -and $parts[1].TrimStart('*') -eq $name) {
                $expected = $parts[0].ToLowerInvariant()
            }
        }
        if (-not $expected) { throw "genroks install: no checksum is published for $name" }
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { throw "genroks install: checksum mismatch for $name, refusing to install" }
        Write-Host "  $check " -ForegroundColor Green -NoNewline
        Write-Host ('Downloaded and verified'.PadRight(34)) -NoNewline
        Write-Host "$platform, SHA-256 checked" -ForegroundColor DarkGray
    }

    $agentArgs = @('install', '--server', $Server, '--token', $Token)
    # The banner was printed above; a file passed with -Binary prints its own.
    if (-not $Binary) { $agentArgs += '--no-banner' }
    if ($AllowInsecureHttp) { $agentArgs += '--allow-insecure-http' }
    if ($Reenroll) { $agentArgs += '--reenroll' }
    & $exe @agentArgs
    if ($LASTEXITCODE -ne 0) { throw "genroks install: the agent could not be installed (exit code $LASTEXITCODE)" }
}
finally {
    Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
}
