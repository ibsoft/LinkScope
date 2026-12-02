$ErrorActionPreference = 'Stop'
$path = Join-Path (Split-Path -Parent $PSScriptRoot) 'setup\wizard.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Complete-Operation' }, $true)
if (-not $definition) { throw 'Setup completion handler is missing.' }
$completeOperation = $definition.Body.GetScriptBlock()
function Is-ClamOperation($verb) { return $false }
function Phase($index,$text,$color) { }
function Record($message) { }
function Start-ApprovedDesktopAgent { $script:agentLaunchRequested=$true }
function Start-Operation($verb) { $script:nextOperation = $verb; return $true }
function End-Report($title,$message,$complete=$false) { $script:reportTitle = $title; $script:reportComplete = $complete }
function Stop-Automatic($message) { throw "Unexpected automatic stop: $message" }
function Reset-Scenario($op,$code,$auto) {
    $script:completedOperation=$op; $script:completedCode=$code; $script:autoActive=$auto
    $script:agentLaunchRequested=$false; $script:nextOperation=''; $script:reportTitle=''; $script:reportComplete=$false
    $script:servicePresent=$true; $script:serviceRunning=$true; $script:usnRunning=$true
    $script:remoteRunning=$true; $script:clamCheck=0; $script:coreCode=0; $script:rebootRequired=$false
}
Reset-Scenario '--upgrade-core' 0 $true
. $completeOperation
if ($script:nextOperation -ne '--install-remote-service') { throw 'Core completion did not start the remote service stage.' }
Reset-Scenario '--install-remote-service' 0 $true
. $completeOperation
if ($script:nextOperation -ne '--install-desktop-agent') { throw 'Remote completion did not start the desktop agent stage.' }
Reset-Scenario '--install-remote-service' 22 $true
. $completeOperation
if ($script:nextOperation -or $script:reportTitle -ne 'Remote Management needs attention') { throw 'Remote failure did not stop the desktop stage.' }
Reset-Scenario '--install-desktop-agent' 1 $true
. $completeOperation
if ($script:reportTitle -ne 'Desktop agent needs attention' -or $script:reportComplete) { throw 'Desktop deployment failure was reported as success.' }
Reset-Scenario '--install-desktop-agent' 0 $true
. $completeOperation
if ($script:reportTitle -ne 'Installation completed' -or -not $script:reportComplete -or -not $script:agentLaunchRequested) { throw 'Successful desktop deployment did not finish automatic setup.' }
Reset-Scenario '--install-desktop-agent' 0 $false
. $completeOperation
if ($script:reportTitle -ne 'Desktop agent installed' -or -not $script:reportComplete) { throw 'Manual desktop deployment did not report its result.' }
Write-Output 'PASS: automatic desktop deployment sequencing, failure handling and manual completion.'
