<#
Checks the release signature check of install.ps1 (Test-SumsSignature) against
signature-vectors.txt, the cases signature_test.sh runs against install.sh.
Works with Windows PowerShell 5.1 and PowerShell 7:

  powershell -NoProfile -ExecutionPolicy Bypass -File packaging/test/signature_test.ps1
#>
$ErrorActionPreference = 'Stop'

# Load only the functions of install.ps1; running the script itself would install the agent.
$installer = Join-Path (Split-Path -Parent $PSScriptRoot) 'install.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($installer, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { $errors; exit 1 }
$functions = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
foreach ($function in $functions) { . ([scriptblock]::Create($function.Extent.Text)) }
if (-not (Get-Command Test-SumsSignature -ErrorAction SilentlyContinue)) { throw 'Test-SumsSignature not found in install.ps1' }

function ConvertFrom-Field([string]$Value) {
    if ($Value -eq '-') { return , (New-Object byte[] 0) }
    return , [Convert]::FromBase64String($Value)
}

$key = $null
$message = $null
$count = 0
$failures = 0
foreach ($line in Get-Content -LiteralPath (Join-Path $PSScriptRoot 'signature-vectors.txt')) {
    $fields = $line.Trim() -split '\s+'
    if ($fields[0] -eq 'key') { $key = $fields[1] }
    elseif ($fields[0] -eq 'message') { $message = ConvertFrom-Field $fields[1] }
    elseif ($fields[0] -eq 'case') {
        $count++
        $data = $message
        if ($fields.Count -gt 4) { $data = ConvertFrom-Field $fields[4] }
        $valid = Test-SumsSignature -Data $data -Signature (ConvertFrom-Field $fields[3]) -PublicKey $key
        $got = if ($valid) { 'valid' } else { 'invalid' }
        if ($got -ne $fields[1]) {
            Write-Host "signature test: $($fields[2]): expected $($fields[1]), got $got"
            $failures++
        }
    }
}
if ($count -eq 0) { throw 'signature test: no cases in signature-vectors.txt' }
if ($failures -gt 0) { Write-Host "signature test: $failures of $count cases failed"; exit 1 }
Write-Host "install.ps1 signature check: $count cases passed with PowerShell $($PSVersionTable.PSVersion)"
