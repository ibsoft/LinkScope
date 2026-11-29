from pathlib import Path
import xml.etree.ElementTree as ET
r=Path(__file__).resolve().parents[1]
ns={'m':'http://schemas.microsoft.com/developer/msbuild/2003'}
m=ET.parse(r/'LinkScope.csproj'); s=ET.parse(r/'setup/LinkScope.Setup.csproj')
ref=m.find('.//m:ProjectReference',ns); assert ref.get('Include')==r'remote\LinkScope.RemoteService.csproj'; assert ref.find('m:ReferenceOutputAssembly',ns).text=='false'
assert s.find('.//m:EmbeddedResource[@Include="$(RemotePayload)"]/m:LogicalName',ns).text=='LinkScope.RemoteService.exe'
for name in ['LinkScope.sln','LinkScope-x64.sln']:
 t=(r/name).read_text(encoding='utf-8-sig'); assert 'remote\\LinkScope.RemoteService.csproj' in t
 assert sum('BC9D8F87' in l and '.Build.0 =' in l for l in t.splitlines())==6
setup=(r/'setup/Setup.cs').read_text(); remote=(r/'setup/RemoteSetup.cs').read_text(); act=(r/'src/ProductActivation.cs').read_text(); wizard=(r/'setup/wizard.ps1').read_text(encoding='utf-8-sig')
assert 'if(verb=="--uninstall")RemoveRemote(log)' in setup
assert setup.index('RunHidden(exe,coreVerb,stage,log)')<setup.index('int remote=installOperation?ProvisionRemote(stage,log,logPath):0;')
assert 'if(installOperation||coreStage)PrepareProviderUpgrade(log);' in setup and 'return 22;' in remote
assert 'Resource("LinkScope.RemoteService.exe")' in remote and 'File.Copy(payload,RemoteExe,false)' in remote
assert 'RemoteLicenseAccess(true)' in remote and 'RemoteLicenseAccess(false)' in remote
assert 'FileSystemRights.Traverse' in remote and 'file?FileSystemRights.Read:' in remote
assert 'NT SERVICE\\LinkScopeRemote' in remote and '"start=","auto"' in remote
assert 'StopRemote();' in remote and 'File.Copy(backup,RemoteExe,false)' in remote
assert 'FileSystemRights.Read,AccessControlType.Allow' in act and 'File.Replace(temp,PathName,null)' in act
assert 'SaveLicense(token.Trim())' in act and act.index('claims=Validate')<act.index('SaveLicense(token.Trim())')
assert 'remoteRunning -and $script:clamCheck' in wizard
assert 'LinkScope.RemoteService.exe' in (r/'tests/Verify-VisualStudioSetup.ps1').read_text()
assert 'LinkScope.RemoteService.exe' in (r/'setup/BuildSetup.cmd').read_text()
assert 'remote\\Program.cs' in (r/'Build.cmd').read_text()
print('PASS: unified source build graph, dual installer payload, setup lifecycle, narrow ACL, atomic activation and wizard readiness source checks. Native Windows execution not tested.')
