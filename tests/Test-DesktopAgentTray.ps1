param([Parameter(Mandatory=$true)][string]$AgentAssembly)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $AgentAssembly).Path)
$type = $assembly.GetType('LinkScope.Remote.AttendedDesktop', $true)
$flags = [Reflection.BindingFlags]'Instance,NonPublic'
$constructor = $type.GetConstructor($flags, $null, [Type[]]@([bool]), $null)
$form = $constructor.Invoke(@($true))
try {
    if ($form.ShowInTaskbar) { throw 'Managed agent appears in the taskbar.' }
    $tray = $type.GetField('tray', $flags).GetValue($form)
    $menu = $type.GetField('trayMenu', $flags).GetValue($form)
    if (-not $tray.Visible -or $tray.Text -ne 'LinkScope desktop: waiting for viewer') { throw 'Waiting notification is missing.' }
    if ($menu.Items[1].Text -ne 'Open desktop viewing' -or $menu.Items[2].Text -ne 'Stop and close') { throw 'Notification actions are missing.' }
    $type.GetField('sharing', $flags).SetValue($form, $true)
    [void]$type.GetMethod('UpdateTray', $flags).Invoke($form, @())
    if ($tray.Text -ne 'LinkScope desktop: sharing active' -or $menu.Items[0].Text -ne 'Sharing active') { throw 'Sharing notification was not updated.' }
    $type.GetField('sharing', $flags).SetValue($form, $false)
    [void]$type.GetMethod('UpdateTray', $flags).Invoke($form, @())
    if ($tray.Text -ne 'LinkScope desktop: waiting for viewer') { throw 'Notification did not return to waiting.' }
    try {
        [void]$type.GetMethod('ApplyInput', $flags).Invoke($form, @('{"kind":"clipboard","action":"copy"}'))
        throw 'Remote copy was accepted without a held Control key.'
    } catch [Management.Automation.MethodInvocationException] {
        $cause = $_.Exception.InnerException
        if ($cause -is [Reflection.TargetInvocationException]) { $cause = $cause.InnerException }
        if ($cause -isnot [IO.IOException]) { throw }
    }
    $menu.Items[2].PerformClick()
    if (-not $form.IsDisposed -or $tray.Visible) { throw 'Stop and close did not dispose the agent notification.' }
    Write-Output 'PASS: notification status, actions, taskbar visibility and disposal.'
} finally {
    if (-not $form.IsDisposed) { $form.Dispose() }
}
