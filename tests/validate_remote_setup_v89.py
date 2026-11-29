"""Static source contracts, not execution of Windows setup or SCM."""
from pathlib import Path
from pygments import lex
from pygments.lexers.dotnet import CSharpLexer
from pygments.token import Comment, String
r=Path(__file__).resolve().parents[1]
w=(r/'setup/wizard.ps1').read_text(encoding='utf-8-sig'); s=(r/'setup/Setup.cs').read_text(); remote=(r/'setup/RemoteSetup.cs').read_text()
assert "'LinkScope service','Remote Management','Desktop agent','Readiness checks'" in w
assert w.count('$remoteRepair=Button')==1 and '$remoteRepair=Button $ac1' in w
assert '$remoteRepair.Add_Click({[void](Start-Operation \'--install-remote\')})' in w
assert "[void](Start-Operation '--upgrade-core')" in w
assert "if($op -in @('--upgrade-core','--upgrade-core-pwa'))" in w
assert "$script:coreCode=$rc" in w
assert "[void](Start-Operation '--install-remote-service');return" in w
assert "[void](Start-Operation '--install-desktop-agent');return" in w
assert "$desktopAgent.Add_Click({[void](Start-Operation '--install-desktop-agent')})" in w
assert 'Desktop agent needs attention' in w
assert 'if(verb=="--install-remote-service")return ProvisionRemote(stage,log,logPath,false);' in s
assert 'if(verb=="--install-desktop-agent")' in s
assert 'and $script:coreCode -eq 0' in w
assert 'Remote Management needs attention' in w and 'Remote Management registered:' in w
assert 'if(remoteStage)return ProvisionRemote(stage,log,logPath);' in s
assert s.index('if(remoteStage)return ProvisionRemote') < s.index('RunHidden(exe,coreVerb,stage,log)')
assert 'int remote=installOperation?ProvisionRemote(stage,log,logPath):0;' in s
assert 'CreateServiceW(manager,RemoteName,RemoteSource,0x0004,0x10,2,1,RemoteCommand,null,IntPtr.Zero,null,@"NT SERVICE\\LinkScopeRemote",null)' in remote
assert '"password=",""' not in remote
assert 'Win32Exception(Marshal.GetLastWin32Error())' in remote
assert 'return 22;' in remote and 'Remote installation failure before rollback' in remote
assert 'RemotePlain(gatePath)' in remote and 'FileShare.None))InstallRemote' in remote
assert 'if(svc.Status!=ServiceControllerStatus.Running)throw' in remote
assert 'RemoteLicenseAccess(true)' in remote and 'RemoteRegistered()' in remote
assert sum(p.read_text().count('extern bool CloseServiceHandle(IntPtr handle)') for p in (r/'setup').glob('*.cs'))==1
for src in (remote,s):
    stack=[]
    for t,v in lex(src,CSharpLexer()):
        if t in Comment or t in String:continue
        for c in v:
            if c in '([{':stack.append(c)
            elif c in ')]}':assert stack and stack.pop()=={')':'(',']':'[','}':'{'}[c]
    assert not stack
print('PASS: V89 automatic remote stage, single manual repair action, null-password virtual account registration, failure reporting and readiness gates (static).')
