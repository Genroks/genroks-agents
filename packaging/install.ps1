<#
.SYNOPSIS
Installs the Genroks agent on Windows.

.DESCRIPTION
Downloads the agent for this computer from the Genroks server, checks its
SHA-256 checksum (and the signature of the checksums when the release is
signed) and runs "genroks-agent install", which connects the computer to
Genroks and schedules a daily check. Run it from PowerShell opened with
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

# Release key that signs SHA256SUMS: ECDSA P-256, base64 of the DER public key. install.sh pins the
# same key. Empty until the first signed release (docs/release-and-signing.md).
$SumsPublicKey = ''

# r and s of a DER-encoded ECDSA signature (as openssl writes it) as the 64 bytes .NET verifies,
# or $null when the bytes are not a strict DER encoding of a P-256 signature.
function ConvertFrom-DerSignature([byte[]]$Der) {
    if ($null -eq $Der -or $Der.Length -lt 8 -or $Der.Length -gt 72 -or $Der[0] -ne 0x30 -or $Der[1] -ne $Der.Length - 2) { return $null }
    $rs = New-Object byte[] 64
    $pos = 2
    foreach ($half in 0, 1) {
        if ($pos + 2 -gt $Der.Length -or $Der[$pos] -ne 0x02) { return $null }
        $start = $pos + 2
        $len = [int]$Der[$pos + 1]
        if ($len -lt 1 -or $start + $len -gt $Der.Length -or $Der[$start] -ge 0x80) { return $null }
        if ($Der[$start] -eq 0) {
            # A leading zero is only allowed in front of a byte with the high bit set.
            if ($len -eq 1 -or $Der[$start + 1] -lt 0x80) { return $null }
            $start++
            $len--
        }
        if ($len -gt 32) { return $null }
        [Array]::Copy($Der, $start, $rs, $half * 32 + 32 - $len, $len)
        $pos = $start + $len
    }
    if ($pos -ne $Der.Length) { return $null }
    return , $rs
}

# True when $Signature (DER) is a valid ECDSA P-256 signature over SHA-256 of $Data by $PublicKey
# (base64 of the DER public key). Uses the .NET ECDsa class (.NET Framework 4.7 or later).
function Test-SumsSignature([byte[]]$Data, [byte[]]$Signature, [string]$PublicKey) {
    $spki = [Convert]::FromBase64String($PublicKey)
    if ($spki.Length -ne 91 -or -not $PublicKey.StartsWith('MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE')) {
        throw 'genroks install: the pinned release key is not an ECDSA P-256 public key'
    }
    $rs = ConvertFrom-DerSignature $Signature
    if ($null -eq $rs) { return $false }
    $point = New-Object System.Security.Cryptography.ECPoint
    $point.X = [byte[]]$spki[27..58]
    $point.Y = [byte[]]$spki[59..90]
    $parameters = New-Object System.Security.Cryptography.ECParameters
    $parameters.Curve = [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256
    $parameters.Q = $point
    $ecdsa = [System.Security.Cryptography.ECDsa]::Create($parameters)
    try {
        return $ecdsa.VerifyData($Data, $rs, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    }
    finally {
        $ecdsa.Dispose()
    }
}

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
        $sumsBytes = [IO.File]::ReadAllBytes($sumsFile)
        $signed = $false
        if ($SumsPublicKey) {
            # An unsigned release answers 404. Any other answer that is not a valid signature stops the install.
            $sigFile = Join-Path $work 'SHA256SUMS.sig'
            $published = $true
            try {
                Invoke-WebRequest -UseBasicParsing -Uri "$Server/agent/v1/download/SHA256SUMS.sig" -OutFile $sigFile
            }
            catch {
                $response = $_.Exception.Response
                if ($null -eq $response -or [int]$response.StatusCode -ne 404) {
                    throw "genroks install: could not download the release signature: $($_.Exception.Message)"
                }
                $published = $false
            }
            if ($published) {
                $sigBytes = New-Object byte[] 0
                if (Test-Path -LiteralPath $sigFile) { $sigBytes = [IO.File]::ReadAllBytes($sigFile) }
                if (-not (Test-SumsSignature -Data $sumsBytes -Signature $sigBytes -PublicKey $SumsPublicKey)) {
                    throw 'genroks install: the release signature does not match SHA256SUMS, refusing to install'
                }
                $signed = $true
            }
        }
        $sums = [Text.Encoding]::UTF8.GetString($sumsBytes)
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
        $detail = if ($signed) { "$platform, signature and SHA-256 checked" } else { "$platform, SHA-256 checked" }
        Write-Host "  $check " -ForegroundColor Green -NoNewline
        Write-Host ('Downloaded and verified'.PadRight(34)) -NoNewline
        Write-Host $detail -ForegroundColor DarkGray
        if (-not $signed) {
            Write-Host '  ! Unsigned release: only the SHA-256 checksum was checked' -ForegroundColor Yellow
        }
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
