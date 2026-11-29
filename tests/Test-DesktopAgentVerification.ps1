param([Parameter(Mandatory=$true)][string]$AgentAssembly)
$ErrorActionPreference = 'Stop'
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class DesktopVerificationTestNative {
    [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError=true)] public static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError=true)] public static extern bool GetKernelObjectSecurity(IntPtr handle, int info, byte[] descriptor, int length, out int needed);
}
'@
function Get-Aces([IntPtr]$handle) {
    $needed = 0
    [void][DesktopVerificationTestNative]::GetKernelObjectSecurity($handle, 4, $null, 0, [ref]$needed)
    if ($needed -le 0) { throw 'Could not size the security descriptor.' }
    $bytes = New-Object byte[] $needed
    if (-not [DesktopVerificationTestNative]::GetKernelObjectSecurity($handle, 4, $bytes, $bytes.Length, [ref]$needed)) {
        throw 'Could not read the security descriptor.'
    }
    $descriptor = New-Object System.Security.AccessControl.RawSecurityDescriptor($bytes, 0)
    return @($descriptor.DiscretionaryAcl)
}
function Check-Grant($before, $after, $sid, $rights) {
    if ($after.Count -ne $before.Count + 1) { throw 'The DACL did not gain exactly one entry.' }
    $matching = @($after | Where-Object {
        $_.AceType -eq [System.Security.AccessControl.AceType]::AccessAllowed -and
        $_.SecurityIdentifier -eq $sid -and $_.AccessMask -eq $rights
    })
    $originalMatching = @($before | Where-Object {
        $_.AceType -eq [System.Security.AccessControl.AceType]::AccessAllowed -and
        $_.SecurityIdentifier -eq $sid -and $_.AccessMask -eq $rights
    })
    if ($matching.Count -ne $originalMatching.Count + 1) { throw 'The narrow service grant was not added.' }
    foreach ($ace in $before) {
        $bytes = New-Object byte[] $ace.BinaryLength
        $ace.GetBinaryForm($bytes, 0)
        $encoded = [Convert]::ToBase64String($bytes)
        $matches = @($after | Where-Object {
            $candidate = New-Object byte[] $_.BinaryLength
            $_.GetBinaryForm($candidate, 0)
            [Convert]::ToBase64String($candidate) -eq $encoded
        })
        if ($matches.Count -eq 0) { throw 'An existing DACL entry was removed or changed.' }
    }
}
$process = [DesktopVerificationTestNative]::GetCurrentProcess()
$token = [IntPtr]::Zero
if (-not [DesktopVerificationTestNative]::OpenProcessToken($process, 0x20008, [ref]$token)) {
    throw 'Could not open the test process token.'
}
try {
    $processBefore = @(Get-Aces $process)
    $tokenBefore = @(Get-Aces $token)
    $assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $AgentAssembly).Path)
    $method = $assembly.GetType('LinkScope.Remote.AttendedDesktop', $true).GetMethod(
        'PermitServiceVerification', [Reflection.BindingFlags]'Static,NonPublic')
    [void]$method.Invoke($null, @())
    $sid = (New-Object System.Security.Principal.NTAccount('NT SERVICE','LinkScope')).Translate([System.Security.Principal.SecurityIdentifier])
    Check-Grant $processBefore @(Get-Aces $process) $sid 0x1000
    Check-Grant $tokenBefore @(Get-Aces $token) $sid 0x8
    Write-Output 'PASS: narrow service grants added; existing process and token DACL entries preserved.'
} finally {
    [void][DesktopVerificationTestNative]::CloseHandle($token)
}
