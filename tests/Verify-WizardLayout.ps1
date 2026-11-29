param([Parameter(Mandatory=$true)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
$setup = Join-Path (Resolve-Path -LiteralPath $OutputDirectory).Path 'LinkScopeSetup.exe'
if(-not (Test-Path -LiteralPath $setup -PathType Leaf)){throw "Missing setup: $setup"}
# Run on an interactive Windows desktop. No services are started or changed.
$p = Start-Process -FilePath $setup -ArgumentList '--check-wizard-layout' -PassThru
try {
    if(-not $p.WaitForExit(60000)){try{$p.Kill()}catch{};throw 'Wizard layout smoke test timed out.'}
    if($p.ExitCode -ne 0){throw "Wizard layout smoke test failed (exit $($p.ExitCode)). Launch setup normally for error details; inspect the newest wizard log under Program Files\LinkScope Setup Logs."}
    Write-Host 'PASS: embedded PowerShell WinForms wizard constructed and pages exercised without installation.'
} finally {$p.Dispose()}
