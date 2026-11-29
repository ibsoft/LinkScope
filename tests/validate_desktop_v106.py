"""Portable source contracts and Chromium viewer tests; not native Windows capture."""
from pathlib import Path
import os,re,xml.etree.ElementTree as ET
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]; src=root/'src'
web=(src/'Web.cs').read_text(); agent=(root/'remote/AttendedDesktop.cs').read_text(); broker=(src/'DesktopViewer.cs').read_text(); protocol=(src/'DesktopProtocol.cs').read_text()
route=web.split('if(r.Path=="/ui/desktop")',1)[1].split('// Remote file operations',1)[0]
for check in ['RemoteTransportAllowed(ip)','session.IsAdmin','session.MfaEnabled','Program.ServiceMode','ProductActivation.Allows(1)','ConsumeMutation','object.ReferenceEquals(live,session)']:assert check in route,check
assert 'r.Header("Origin")' in web and 'X-CSRF-Token' in web
for check in ['SessionId==0','ActiveDesktop(sessionId)','SHARING','Stop sharing','PipeSecurity','WellKnownSidType.NetworkSid','IsInRole(coreSid)','DesktopProtocol.Mac(secret,"request"','seen.Add(nonce)','owner!=null','TotalSeconds<300','CopyFromScreen']:assert check in agent,check
for check in ['SemaphoreSlim(1,1)','ProcessIdToSessionId','session==0','DesktopProtocol.Mac(s.Secret,"response"','object.ReferenceEquals(current.Owner,session)','current.Last<250','current=null','MaxFrame']:assert check in broker,check
setup=(root/'setup/RemoteSetup.cs').read_text()
assert 'ProvisionDesktopAgent(payload,log)' in setup and 'WellKnownSidType.InteractiveSid' in setup and 'LinkScope.SessionAgent.exe' in setup
assert 'SendInput' not in agent and 'HMACSHA256' in protocol and '2 * 1024 * 1024' in protocol
for f in ['LinkScope.csproj','remote/LinkScope.RemoteService.csproj']:ET.parse(root/f)
assert 'src\\LicenseTrust.cs' in (root/'LinkScope.csproj').read_text() and not (src/'LicenseTrust.cs').exists()
html=(src/'remote-control.html').read_text();main=re.search(r'<main class="rd-workspace".*?</main>',html,re.S).group()
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
    page=browser.new_page(viewport={'width':1366,'height':768})
    page.set_content('<html><body data-page="remote-control">'+main+'</body></html>')
    for f in ('theme.css','app.css','desktop.css'):page.add_style_tag(content=(src/f).read_text())
    page.evaluate('''()=>{window.calls=[];window.denyFrame=false;window.fakeSession={admin:true,mfaEnabled:true,developmentRemoteHttp:true,csrf:'test'};window.fetch=async(path,opt)=>{if(path==='/ui/session')return new Response(JSON.stringify(window.fakeSession));const p=JSON.parse(opt.body);window.calls.push({action:p.action,nonce:opt.headers['X-Request-Nonce'],csrf:opt.headers['X-CSRF-Token'],width:p.width,quality:p.quality});if(p.action==='connect')return new Response(JSON.stringify({lease:'c'.repeat(32)}));if(p.action==='disconnect')return new Response('{}');if(window.denyFrame)return new Response(JSON.stringify({error:'Sharing ended'}),{status:403});let c=document.createElement('canvas');c.width=640;c.height=360;let ctx=c.getContext('2d');ctx.fillStyle='#336699';ctx.fillRect(0,0,640,360);const blob=await new Promise(r=>c.toBlob(r,'image/jpeg'));return new Response(blob,{headers:{'Content-Type':'image/jpeg'}});};}''')
    page.add_script_tag(content=(src/'desktop.js').read_text());page.wait_for_function("!document.getElementById('rd-pair').disabled")
    assert page.locator('#rd-dev').is_visible();assert all(a.get_attribute('rel')=='noopener noreferrer' for a in page.locator('a[target="_blank"]').all())
    page.locator('#rd-pair').click();page.locator('#rd-invite').fill('bad');page.locator('#rd-submit').click();assert 'Invalid' in page.locator('#rd-connect-error').inner_text()
    page.locator('#rd-invite').fill('a'*32+'.'+'b'*64);page.locator('#rd-submit').click();page.wait_for_function("!document.getElementById('rd-canvas').hidden")
    assert page.locator('#rd-resolution').inner_text()=='640 × 360';assert page.locator('#rd-invite').input_value()==''
    page.locator('#rd-options').click();page.locator('#rd-profile').select_option('640,40');page.locator('#rd-scale').select_option('actual');page.locator('[data-close="rd-settings"]').click()
    page.wait_for_function("window.calls.some(x=>x.action==='frame'&&x.width===640&&x.quality===40)")
    assert page.locator('#rd-stage').evaluate("el=>el.classList.contains('actual')")
    page.locator('#rd-stop').click();page.wait_for_function("window.calls.some(x=>x.action==='disconnect')");assert page.locator('#rd-canvas').is_hidden()
    page.locator('#rd-pair').click();page.locator('#rd-invite').fill('a'*32+'.'+'b'*64);page.locator('#rd-submit').click();page.wait_for_function("!document.getElementById('rd-canvas').hidden")
    page.evaluate('window.denyFrame=true');page.wait_for_function("document.getElementById('rd-canvas').hidden");assert 'Sharing ended' in page.locator('#rd-state').inner_text()
    calls=page.evaluate('window.calls');assert all(c['csrf']=='test' and re.fullmatch('[a-f0-9]{32}',c['nonce']) for c in calls);assert len(set(c['nonce'] for c in calls))==len(calls)
    for width in (390,768,1920):
        page.set_viewport_size({'width':width,'height':900});assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+1'),width
    page.close()
    for session in ({'admin':False,'mfaEnabled':True,'developmentRemoteHttp':True},{'admin':True,'mfaEnabled':False,'developmentRemoteHttp':True},{'admin':True,'mfaEnabled':True,'developmentRemoteHttp':False}):
        p=browser.new_page();p.set_content('<body>'+main+'</body>');p.evaluate('(s)=>{window.fetch=async()=>new Response(JSON.stringify(s))}',session);p.add_script_tag(content=(src/'desktop.js').read_text());p.wait_for_function("document.getElementById('rd-state').textContent!=='Disconnected'");assert p.locator('#rd-pair').is_disabled();p.close()
    browser.close()
print('PASS: V106 source contracts, viewer pairing, JPEG rendering, settings, per-request nonces, disconnect, refused frame clearing, browser authorization states and viewport bounds (simulated backend).')
