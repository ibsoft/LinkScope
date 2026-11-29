"""Console readiness UI and source guards; Windows P/Invoke and shortcut COM are not exercised."""
from pathlib import Path
import os,re
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1];src=root/'src'
broker=(src/'DesktopViewer.cs').read_text(); web=(src/'Web.cs').read_text();setup=(root/'setup/RemoteSetup.cs').read_text();html=(src/'remote-viewer.html').read_text();main=(src/'remote-control.html').read_text()
assert main.split('<main',1)[1]==html.split('<main',1)[1]
status=broker.split('if(v.action=="status")',1)[1].split('if(v.action=="connect")',1)[0]
assert 'v.invitation!=null||v.lease!=null' in status and 'if(!authorized())' in status and 'unattended=false,interactive=false,agentVerified=false' in status
assert 'Frame(' not in status and 'current=' not in status
assert 'WTSGetActiveConsoleSessionId()!=id' in broker and 'WTSFreeMemory(buffer)' in broker
assert 'WTSQuerySessionInformationW(IntPtr.Zero,id,5' in broker and 'WTSQuerySessionInformationW(IntPtr.Zero,id,8' in broker
assert 'Desktop readiness check' in web and 'session.ConsumeMutation' in web
assert 'DesktopSharingShortcut(target,log,false)' in setup and 'DesktopSharingShortcut(null,log,true)' in setup
assert 'Unmanaged Start menu shortcut exists; not overwritten.' in setup and 'CommonPrograms' in setup
assert '--share-desktop' not in html and 'LinkScope Desktop Sharing' in html
assert 'LicenseTrust.cs' in (root/'LinkScope.csproj').read_text() and not (src/'LicenseTrust.cs').exists()
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
    p=browser.new_page(viewport={'width':1000,'height':750});errors=[];p.on('pageerror',lambda e: errors.append(str(e)))
    p.set_content(re.sub(r'<script[^>]*>.*?</script>|<link[^>]*>','',html,flags=re.S))
    for f in ('theme.css','app.css','desktop.css'):p.add_style_tag(content=(src/f).read_text())
    p.evaluate('''()=>{window.calls=[];window.readiness='no-console';window.fail=false;window.fetch=async(path,opt)=>{if(path==='/ui/session')return new Response(JSON.stringify({admin:true,mfaEnabled:true,developmentRemoteHttp:true,csrf:'test'}));const r=JSON.parse(opt.body);window.calls.push({r,headers:opt.headers});if(window.fail)return new Response(JSON.stringify({error:'Not authorized'}),{status:403});return new Response(JSON.stringify({console:window.readiness,unattended:false,interactive:false,agentVerified:false}));}}''')
    p.add_script_tag(content=(src/'desktop.js').read_text());p.wait_for_function("!document.getElementById('rd-pair').disabled")
    p.locator('#rd-pair').click();assert 'Not checked' in p.locator('#rd-ready-result').inner_text()
    for status,expected in [('no-console','No active physical console'),('inactive-console','console is not active'),('no-user','No signed-in console user'),('user-present','Unlock state and sharing-agent availability are not verified'),('unknown','could not be verified'),('<script>','could not be verified')]:
        p.evaluate('(s)=>window.readiness=s',status);p.locator('#rd-check-ready').click();p.wait_for_function('(s)=>document.getElementById("rd-ready-result").textContent.includes(s)',arg=expected)
        assert not p.locator('#rd-check-ready').is_disabled()
    p.evaluate('window.fail=true');p.locator('#rd-check-ready').click();p.wait_for_function("document.getElementById('rd-ready-result').textContent.includes('Not authorized')")
    calls=p.evaluate('window.calls');assert len(calls)==7 and all(c['r']['action']=='status' and 'invitation' not in c['r'] and 'lease' not in c['r'] and c['headers']['X-CSRF-Token']=='test' for c in calls)
    assert len({c['headers']['X-Request-Nonce'] for c in calls})==len(calls)
    for width in (390,768,1920):
        p.set_viewport_size({'width':width,'height':720});assert p.locator('#rd-connect-dialog').evaluate('el=>el.scrollWidth<=el.clientWidth+2')
    assert p.locator('#rd-canvas').is_hidden() and not errors,errors
    browser.close()
print('PASS: V109 read-only console readiness UI, status/error mapping, nonce/CSRF, no frame or lease, viewport bounds, installer source guards. Native Windows calls untested.')
