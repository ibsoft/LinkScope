"""Portable source/project checks only; does not execute Windows service or PowerShell."""
from pathlib import Path
import xml.etree.ElementTree as ET
import re
root=Path(__file__).resolve().parents[1]
r=root/'remote'
ns={'m':'http://schemas.microsoft.com/developer/msbuild/2003'}
p=ET.parse(r/'LinkScope.RemoteService.csproj')
assert p.find('.//m:TargetFrameworkVersion',ns).text=='v4.8'
assert p.find('.//m:LangVersion',ns).text=='5'
for node in p.findall('.//m:Compile',ns):
    assert (r/node.attrib['Include'].replace('\\','/')).is_file()
assert {n.attrib['Include'] for n in p.findall('.//m:Compile',ns)}=={'Program.cs','Entitlements.cs','FileExchange.cs',r'..\src\LicenseFormat.cs',r'..\src\LicenseTrust.cs'}
assert (root/'linkscope.ico').is_file()
service=(r/'Program.cs').read_text(); ent=(r/'Entitlements.cs').read_text(); script=(r/'Manage-RemoteService.ps1').read_text()
assert 'expected.Equals(identity.User)' in service and 'SessionId != 0' in service and 'WindowsBuiltInRole.Administrator' in service
assert 'ServiceBase.Run(new RemoteService())' in service and 'TimeSpan.FromSeconds(30)' in service and 'TimeSpan.FromMinutes(5)' in service
assert 'LicenseFormat.Verify(token, rsa, machine, DateTime.UtcNow)' in ent and 'new EntitlementStatus("publisher-unconfigured")' in ent
assert 'FileAccess.Read, FileShare.Read | FileShare.Delete' in ent and 'stream.Length > 8192' in ent and 'FileAttributes.ReparsePoint' in ent
assert 'File.Write' not in ent and 'LicensePath' in ent and 'remote-license.json' in ent
assert 'network listener OFF' in ent and 'read-only file exchange' in ent
for forbidden in ['HttpListener','TcpListener','WebSocket','Socket(', 'SendInput','CreateProcessAsUser','File.WriteAll','Process.Start(']:
    assert forbidden not in service+ent, forbidden
assert 'start= demand' in script and 'NT SERVICE\\$name' in script and 'SetAccessRuleProtection($true,$false)' in script
assert 'FileSystemRights]::Read' in script and 'FileSystemRights]::Traverse' in script and 'Set-LicenseRead $false' in script
assert 'Remove-Item' not in script and 'New-NetFirewallRule' not in script
assert 'remote\\LinkScope.RemoteService' in (root/'LinkScope.csproj').read_text()
assert 'remote\\LinkScope.RemoteService' in (root/'LinkScope.sln').read_text(encoding='utf-8-sig')
print('PASS: V87 project inclusion, shared license source, restricted service identity, bounded read-only verification and provisioning source contracts. No native execution.')
