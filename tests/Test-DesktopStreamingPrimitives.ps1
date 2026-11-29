param([Parameter(Mandatory=$true)][string]$CoreAssembly)
$ErrorActionPreference = 'Stop'
$assembly = [Reflection.Assembly]::LoadFrom($CoreAssembly)
$flags = [Reflection.BindingFlags]'Instance,NonPublic'

$replayType = $assembly.GetType('LinkScope.Desktop.DesktopReplayWindow', $true)
$replay = [Activator]::CreateInstance($replayType, $true)
$accept = $replayType.GetMethod('Accept', $flags)
function Accept([long]$sequence) { return $accept.Invoke($replay, @($sequence)) }
if ((Accept 0) -or !(Accept 2) -or !(Accept 1) -or (Accept 1) -or !(Accept 66) -or (Accept 2) -or !(Accept 65) -or (Accept 65)) {
    throw 'Desktop replay window did not reject duplicates or stale sequences.'
}
for ($i = 67; $i -le 100000; $i++) {
    if (!(Accept $i)) { throw "Desktop replay window exhausted at $i." }
}

$viewer = $assembly.GetType('LinkScope.DesktopViewer', $true)
$stateType = $viewer.GetNestedType('StreamState', [Reflection.BindingFlags]'NonPublic')
$state = [Activator]::CreateInstance($stateType, $true)
$ready = $stateType.GetProperty('Ready', $flags)
$next = $stateType.GetMethod('Next', $flags)
$ack = $stateType.GetMethod('Acknowledge', $flags)
for ($i = 1; $i -le 8; $i++) {
    if (!$ready.GetValue($state, $null) -or $next.Invoke($state, @(10000)) -ne $i) { throw 'Unexpected stream window state.' }
}
if ($ready.GetValue($state, $null) -or $ack.Invoke($state, @([long]9)) -or !$ack.Invoke($state, @([long]2)) -or !$ready.GetValue($state, $null) -or $ack.Invoke($state, @([long]2))) {
    throw 'Stream acknowledgement did not enforce the bounded window.'
}
$bytesState = [Activator]::CreateInstance($stateType, $true)
for ($i = 0; $i -lt 4; $i++) { [void]$next.Invoke($bytesState, @(262144)) }
if ($ready.GetValue($bytesState, $null) -or !$ack.Invoke($bytesState, @([long]1)) -or !$ready.GetValue($bytesState, $null)) {
    throw 'Stream byte limit was not released by cumulative acknowledgements.'
}
$largeState = [Activator]::CreateInstance($stateType, $true)
[void]$next.Invoke($largeState, @(2097164))
if ($ready.GetValue($largeState, $null) -or !$ack.Invoke($largeState, @([long]1)) -or !$ready.GetValue($largeState, $null)) {
    throw 'One large frame did not respect backpressure.'
}
$inputType = $assembly.GetType('LinkScope.DesktopInput', $true)
$validateBatch = $viewer.GetMethod('ValidateInputBatch', [Reflection.BindingFlags]'Static,NonPublic')
$key = [Activator]::CreateInstance($inputType)
$key.kind = 'key'; $key.inputAction = 'down'; $key.key = 65
$valid = [Array]::CreateInstance($inputType, 1); $valid[0] = $key
[void]$validateBatch.Invoke($null, @(,$valid))
$bad = [Activator]::CreateInstance($inputType)
$bad.kind = 'clipboard'; $bad.inputAction = 'set'; $bad.text = 'blocked'
function Assert-InvalidBatch($items) {
    $array = [Array]::CreateInstance($inputType, $items.Count)
    for ($i = 0; $i -lt $items.Count; $i++) { $array[$i] = $items[$i] }
    try { [void]$validateBatch.Invoke($null, @(,$array)); throw 'Invalid input batch was accepted.' }
    catch [Management.Automation.MethodInvocationException] { if ($_.Exception.InnerException.GetType().Name -ne 'HttpError') { throw } }
}
Assert-InvalidBatch @()
Assert-InvalidBatch @($key, $bad)
Assert-InvalidBatch @($key, $key, $key, $key, $key, $key, $key, $key, $key)
$payload = $viewer.GetMethod('InputPayload', [Reflection.BindingFlags]'Static,NonPublic')
$copy = [Activator]::CreateInstance($inputType)
$copy.kind = 'clipboard'; $copy.inputAction = 'copy'
$copyPayload = $payload.Invoke($null, @($copy))
if ($copyPayload.kind -ne 'clipboard' -or $copyPayload.action -ne 'copy') { throw 'Remote clipboard copy was not passed to the agent.' }
Assert-InvalidBatch @($copy)

$shareType = $viewer.GetNestedType('Share', [Reflection.BindingFlags]'NonPublic')
$noteInput = $shareType.GetMethod('NoteInput', $flags)
$script:inputAuditCount = 0
$started = [Action]{ $script:inputAuditCount++ }
$share = [Activator]::CreateInstance($shareType, $true)
[void]$noteInput.Invoke($share, @($null))
for ($i = 0; $i -lt 100; $i++) { [void]$noteInput.Invoke($share, @($started)) }
if ($script:inputAuditCount -ne 1) { throw 'Input activity was not reported exactly once for a desktop share.' }
$secondShare = [Activator]::CreateInstance($shareType, $true)
[void]$noteInput.Invoke($secondShare, @($started))
if ($script:inputAuditCount -ne 2) { throw 'A new desktop share did not report its own input activity.' }

$requestType = $assembly.GetType('LinkScope.Request', $true)
$request = [Activator]::CreateInstance($requestType, $true)
$pathField = $requestType.GetField('Path', $flags)
$actionField = $requestType.GetField('AuditAction', $flags)
$suppress = $assembly.GetType('LinkScope.Web', $true).GetMethod('SuppressDesktopAudit', [Reflection.BindingFlags]'Static,NonPublic')
$pathField.SetValue($request, '/ui/desktop')
foreach ($action in @('Desktop frame', 'Desktop remote input')) {
    $actionField.SetValue($request, $action)
    if (!$suppress.Invoke($null, @($request, 200)) -or $suppress.Invoke($null, @($request, 403)) -or $suppress.Invoke($null, @($request, 503))) {
        throw "Unexpected audit suppression for $action."
    }
}
foreach ($action in @('Desktop remote input started', 'Desktop remote clipboard read', 'Desktop local clipboard write', 'Managed desktop connect with full control')) {
    $actionField.SetValue($request, $action)
    if ($suppress.Invoke($null, @($request, 200))) { throw "Important audit event was suppressed: $action." }
}
$pathField.SetValue($request, '/ui/files'); $actionField.SetValue($request, 'Desktop remote input')
if ($suppress.Invoke($null, @($request, 200)) -or $suppress.Invoke($null, @($null, 200))) { throw 'Unrelated audit event was suppressed.' }

$adaptiveType = $viewer.GetNestedType('AdaptiveWidth', [Reflection.BindingFlags]'NonPublic')
$adaptive = [Activator]::CreateInstance($adaptiveType, $true)
$choose = $adaptiveType.GetMethod('Choose', $flags)
$observe = $adaptiveType.GetMethod('Observe', $flags)
if ($choose.Invoke($adaptive, @(1280)) -ne 1280) { throw 'Incorrect initial adaptive width.' }
for ($i = 0; $i -lt 8; $i++) { [void]$observe.Invoke($adaptive, @(1280, 34, [long]100)) }
$reduced = $choose.Invoke($adaptive, @(1280))
if ($reduced -ge 1280 -or $reduced -lt 480) { throw 'Slow streaming did not reduce adaptive width.' }
for ($i = 0; $i -lt 60; $i++) { [void]$observe.Invoke($adaptive, @(1280, 34, [long]1)) }
if ($choose.Invoke($adaptive, @(1280)) -le $reduced) { throw 'Adaptive width did not recover on a fast stream.' }

Add-Type -AssemblyName System.Web.Extensions
$serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
$configType = $assembly.GetType('LinkScope.Config', $true)
$json = Get-Content (Join-Path $PSScriptRoot '..\src\default.json') -Raw
$config = $serializer.Deserialize($json, $configType)
$duration = $configType.GetProperty('DesktopSessionMinutes')
$validate = $configType.GetMethod('Validate', [Reflection.BindingFlags]'Static,NonPublic')
if ($duration.GetValue($config, $null) -ne 60) { throw 'Default desktop session duration is not 60 minutes.' }
$oldConfig = $serializer.Deserialize(($json -replace '"DesktopSessionMinutes"\s*:\s*60\s*,', ''), $configType)
if ($duration.GetValue($oldConfig, $null) -ne 60) { throw 'Existing configurations did not receive the default desktop session duration.' }
foreach ($minutes in @(1, 1440)) {
    $duration.SetValue($config, $minutes, $null)
    [void]$validate.Invoke($null, @($config))
}
foreach ($minutes in @(0, 1441)) {
    $duration.SetValue($config, $minutes, $null)
    try { [void]$validate.Invoke($null, @($config)); throw "Duration $minutes was accepted." }
    catch [Management.Automation.MethodInvocationException] {
        if ($_.Exception.InnerException -isnot [IO.InvalidDataException]) { throw }
    }
}
Write-Host 'PASS: replay window, bounded acknowledgements, per-session input auditing, adaptive width and session duration limits.'
