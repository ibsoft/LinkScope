"""Managed-only source guards and simulated HTTPS browser lifecycle; no Windows integration."""
from pathlib import Path
import re, os, xml.etree.ElementTree as ET
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1];src=root/'src'
broker=(src/'DesktopViewer.cs').read_text();web=(src/'Web.cs').read_text();agent=(root/'remote/AttendedDesktop.cs').read_text();setup=(root/'setup/RemoteSetup.cs').read_text();policy=(src/'DesktopPolicy.cs').read_text()
assert 'if(v.action=="connect")' not in broker and 'if(v.action=="connect-managed")' in broker
assert 'if(!https&&!development)throw' in broker
desktop_route=web.split('if(r.Path=="/ui/desktop")',1)[1].split('// Remote file operations',1)[0]
assert 'IPAddress.IsLoopback' in desktop_route and 'development-enable' in desktop_route and 'development-disable' in desktop_route
assert 'VerifyManagedAgent(pid,console)' in broker and 'OpenProcessToken' in broker and 'QueryFullProcessImageNameW' in broker
assert 'v.invitation!=null||v.lease!=null' in broker and 'object.ReferenceEquals(current.Owner,session)' in broker
assert 'DesktopPolicy.EnabledForCurrentUser()' in agent and 'ActiveDesktop(sessionId)' in agent and 'IsInRole(coreSid)' in agent
assert 'WellKnownSidType.NetworkSid' in agent and 'DesktopProtocol.Mac(secret,"request"' in agent
assert '--share-desktop' not in (root/'remote/Program.cs').read_text()
assert 'DesktopSharingShortcut(null,log,true)' in setup and 'ManagedStartup(true,log)' in setup and 'RequireAdmin();' in setup
assert 'AreAccessRulesProtected' in policy and 'FileAttributes.ReparsePoint' in policy
assert 'SendInput' in agent and 'KEYBDINPUT' in agent and 'MOUSEINPUT' in agent
assert 'managed-control.sid' in setup and 'DesktopPolicy.ControlEnabledForCurrentUser()' in agent
assert 'Screen.AllScreens' in agent and 'Clipboard.GetText' in agent and 'Clipboard.SetText' in agent
assert 'AutoAdminLogon' not in setup
for p in (root/'LinkScope.csproj',root/'remote/LinkScope.RemoteService.csproj'):ET.parse(p)
html=(src/'remote-viewer.html').read_text();main=(src/'remote-control.html').read_text()
assert main.split('<main',1)[1]==html.split('<main',1)[1]
assert 'Developer Options' in (src/'settings.html').read_text()
assert 'developmentLoopback' in web and 'development-enable' in web
assert 'rd-invite' not in html and 'rd-invite' not in (src/'desktop.js').read_text()
markup=re.sub(r'<script[^>]*>.*?</script>|<link[^>]*>','',html,flags=re.S)
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
    p=browser.new_page(viewport={'width':1366,'height':768});errors=[];p.on('pageerror',lambda e: errors.append(str(e)))
    # The sandbox blocks navigation. Simulate the scheme only in this test copy of JS.
    p.set_content(markup)
    for f in ('theme.css','app.css','desktop.css'):p.add_style_tag(content=(src/f).read_text())
    p.evaluate('''()=>{window.calls=[];window.ready=false;window.denied=false;window.fetch=async(path,opt)=>{if(path==='/ui/session')return new Response(JSON.stringify({admin:true,mfaEnabled:true,developmentRemoteHttp:false,csrf:'test'}));const r=JSON.parse(opt.body);window.calls.push({r,headers:opt.headers});if(r.action==='status')return new Response(JSON.stringify({console:window.ready?'user-present':'no-user',managedPolicy:true,unattended:window.ready,agentVerified:window.ready,monitors:[{index:0,primary:true,width:640,height:360}]}));if(r.action==='connect-managed')return new Response(JSON.stringify({lease:'c'.repeat(32),computer:'TEST',windows:'test',managed:true}));if(r.action==='disconnect')return new Response('{}');if(window.denied)return new Response(JSON.stringify({error:'Managed authorization expired'}),{status:403});let c=document.createElement('canvas');c.width=640;c.height=360;c.getContext('2d').fillRect(0,0,640,360);return new Response(await new Promise(r=>c.toBlob(r,'image/jpeg')),{headers:{'Content-Type':'image/jpeg'}});}}''')
    p.evaluate("window.WebSocket=undefined")
    p.add_script_tag(content=(src/'desktop.js').read_text().replace('location.protocol',"'https:'"));p.wait_for_function("!document.getElementById('rd-pair').disabled")
    p.locator('#rd-pair').click();p.wait_for_function("document.getElementById('rd-ready-result').textContent.includes('No signed-in')");assert p.locator('#rd-submit').is_disabled()
    p.evaluate('window.ready=true');p.locator('#rd-check-ready').click();p.wait_for_function("!document.getElementById('rd-submit').disabled");assert 'Approved desktop ready' in p.locator('#rd-ready-result').inner_text()
    p.locator('#rd-submit').click();p.wait_for_function("!document.getElementById('rd-canvas').hidden");assert '640' in p.locator('#rd-resolution').inner_text() and '360' in p.locator('#rd-resolution').inner_text()
    p.evaluate('window.denied=true');p.wait_for_function("document.getElementById('rd-canvas').hidden");assert 'Managed authorization expired' in p.locator('#rd-state').inner_text()
    calls=p.evaluate('window.calls');assert all('invitation' not in x['r'] and x['headers']['X-CSRF-Token']=='test' for x in calls);assert len({x['headers']['X-Request-Nonce'] for x in calls})==len(calls)
    assert any(x['r']['action']=='connect-managed' for x in calls) and not any(x['r']['action']=='connect' for x in calls)
    assert not errors,errors
    p.close();p=browser.new_page();p.set_content(markup);p.evaluate("window.fetch=async()=>new Response(JSON.stringify({admin:true,mfaEnabled:true,developmentRemoteHttp:true,csrf:'test'}))");p.add_script_tag(content=(src/'desktop.js').read_text());p.wait_for_function("document.getElementById('rd-state').textContent.includes('HTTPS required')");assert p.locator('#rd-pair').is_disabled()
    browser.close()
print('PASS: managed-only source guards, HTTPS-only UI, no-user refusal, readiness, managed connect, real JPEG decoding, authorization-loss clearing, nonce/CSRF. Windows not tested.')
