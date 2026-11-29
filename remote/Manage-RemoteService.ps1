# Local pilot only. Elevated 64-bit Windows PowerShell 5.1.
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param([Parameter(Mandatory=$true)][ValidateSet('Install','GrantLicenseRead','Start','Stop','Status','Uninstall')][string]$Action)
$ErrorActionPreference='Stop'
$name='LinkScopeRemote'; $account="NT SERVICE\$name"; $source='LinkScope Remote Management'
$root=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'LinkScope'
$settings=Join-Path $root 'settings'; $license=Join-Path $settings 'remote-license.json'
$install=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'LinkScope Remote Management'
$exe=Join-Path $install 'LinkScope.RemoteService.exe'; $command='"'+$exe+'" --service'
$sc=Join-Path $env:SystemRoot 'System32\sc.exe'
if(-not [Environment]::Is64BitProcess){throw 'Use 64-bit Windows PowerShell.'}
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
if(-not ([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run as Administrator.'}
$admin=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'); $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$sha=[Security.Cryptography.SHA1]::Create()
try{$hash=$sha.ComputeHash([Text.Encoding]::Unicode.GetBytes($name.ToUpperInvariant()))}finally{$sha.Dispose()}
$sid=[Security.Principal.SecurityIdentifier]::new('S-1-5-80-'+((0..4|ForEach-Object{[BitConverter]::ToUInt32($hash,4*$_)}) -join '-'))
function Assert-PlainPath([string]$p){
    $i=Get-Item -LiteralPath $p -Force
    while($null -ne $i){if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Reparse point refused: $($i.FullName)"};if($i -is [IO.FileInfo]){$i=$i.Directory}else{$i=$i.Parent}}
}
function Invoke-Sc([string]$arguments){
    $psi=[Diagnostics.ProcessStartInfo]::new($sc,$arguments); $psi.UseShellExecute=$false
    $p=[Diagnostics.Process]::Start($psi);try{$p.WaitForExit();if($p.ExitCode -ne 0){throw "SCM operation failed: $($p.ExitCode)"}}finally{$p.Dispose()}
}
function Assert-Service {
    $r=Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
    if($r.ImagePath -cne $command -or $r.ObjectName -ine $account -or $r.Type -ne 16){throw 'Unexpected service configuration; refusing to manage it.'}
    Assert-PlainPath $exe
}
function Set-LicenseRead([bool]$grant){
    foreach($p in @($root,$settings,$license)){
        if(-not (Test-Path -LiteralPath $p)){if($grant){throw "Activate LinkScope first: $p missing"};continue}
        Assert-PlainPath $p
        $acl=Get-Acl -LiteralPath $p
        if($grant){
            $rights=if($p -eq $license){[Security.AccessControl.FileSystemRights]::Read}else{[Security.AccessControl.FileSystemRights]::Traverse -bor [Security.AccessControl.FileSystemRights]::ReadAttributes -bor [Security.AccessControl.FileSystemRights]::Synchronize}
            $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,$rights,[Security.AccessControl.AccessControlType]::Allow)
            $acl.SetAccessRule($rule)
        }else{
            foreach($rule in @($acl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier])|Where-Object{$_.IdentityReference -eq $sid})){$acl.RemoveAccessRuleSpecific($rule)}
        }
        Set-Acl -LiteralPath $p -AclObject $acl
    }
}
if($Action -eq 'Status'){
    Assert-Service
    Get-Service -Name $name
    Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName=$source;Id=8700,8701,8702} -MaxEvents 12 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,LevelDisplayName,Message | Format-List
    Write-Host 'Events are historical. A running service and a fresh 8701 event are both required; no remote feature is operational in V87.'
    return
}
if(-not $PSCmdlet.ShouldProcess($name,$Action)){return}
switch($Action){
    'Install' {
        if(Get-Service -Name $name -ErrorAction SilentlyContinue){throw 'Service already exists; uninstall the foundation first. No in-place overwrite.'}
        if(Test-Path -LiteralPath $install){throw 'Installation directory exists; inspect and remove the previous binary manually before reinstalling.'}
        $built=Join-Path $PSScriptRoot 'bin\Release\LinkScope.RemoteService.exe'
        Assert-PlainPath $built; Assert-PlainPath (Split-Path -Parent $install); Assert-PlainPath $license
        $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false);$acl.SetOwner($admin)
        $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
        foreach($s in @($admin,$system,$sid)){
            $rights=if($s -eq $sid){[Security.AccessControl.FileSystemRights]::ReadAndExecute}else{[Security.AccessControl.FileSystemRights]::FullControl}
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($s,$rights,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
        }
        [IO.Directory]::CreateDirectory($install,$acl)|Out-Null
        Copy-Item -LiteralPath $built -Destination $exe
        if((Get-FileHash -LiteralPath $built -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash){throw 'Binary copy verification failed.'}
        if(-not [Diagnostics.EventLog]::SourceExists($source)){New-EventLog -LogName Application -Source $source}
        elseif([Diagnostics.EventLog]::LogNameFromSourceName($source,'.') -ne 'Application'){throw 'Unexpected event source registration.'}
        $scArgs='create '+$name+' binPath= "\"'+$exe+'\" --service" start= demand type= own obj= "'+$account+'" password= "" DisplayName= "LinkScope Remote Management"'
        Invoke-Sc $scArgs
        Assert-Service
        Set-LicenseRead $true
        Write-Host 'Installed in Manual startup mode, not started. Use Start explicitly. No listener or firewall rule created.'
    }
    'GrantLicenseRead' {Assert-Service;Set-LicenseRead $true}
    'Start' {Assert-Service;Start-Service -Name $name;Get-Service -Name $name}
    'Stop' {Assert-Service;Stop-Service -Name $name;Get-Service -Name $name}
    'Uninstall' {Assert-Service;Stop-Service -Name $name;Set-LicenseRead $false;Invoke-Sc ('delete '+$name);Write-Host 'Service removed. Binary directory and event history deliberately retained; inspect and remove binary directory manually if desired.'}
}
