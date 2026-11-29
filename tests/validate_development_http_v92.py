"""Source contracts and simulated browser transport states; does not execute native C#."""
from pathlib import Path
import os
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1];src=root/'src'
web=(src/'Web.cs').read_text();gate=web.split('bool DevelopmentRemoteHttp(string ip)',1)[1].split('bool RemoteTransportAllowed',1)[0]
for fragment in ['running.UseHttps||ProductionTransportPolicy.Active','IPAddress.IsLoopback(peer)','IPAddress.IsLoopback(bind)','AppDomain.CurrentDomain.BaseDirectory','development-remote-http.enabled','FileAttributes.Directory|FileAttributes.ReparsePoint','catch(Exception){return false;}']:
    assert fragment in gate,fragment
assert 'return running.UseHttps||DevelopmentRemoteHttp(ip);' in web
assert 'developmentRemoteHttp=session.IsAdmin&&DevelopmentRemoteHttp(ip)' in web
assert 'if(!RemoteTransportAllowed(ip)||liveSession==null' in web
assert 'session.ConsumeMutation' in web and '[development HTTP]' in web
assert 'if(!IPAddress.IsLoopback(addr) && (!c.UseHttps' in (src/'Config.cs').read_text()
assert 'if(!cfg.UseHttps)throw' in (src/'Http.cs').read_text()
assert not any(root.rglob('development-remote-http.enabled'))
activation='<main>'+(src/'activation.html').read_text().split('<main>',1)[1].split('</main>',1)[0]+'</main>'
files='<main>'+(src/'files.html').read_text().split('<main class="files-workspace">',1)[1].split('</main>',1)[0]+'</main>'
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
    for scheme,dev,mfa,allowed in [('http:',False,True,False),('http:',True,True,True),('https:',False,True,True),('http:',True,False,True)]:
        page=browser.new_page();page.set_content(activation)
        page.evaluate('''([dev,mfa])=>{window.fetch=async(path,opt)=>new Response(JSON.stringify(path==='/ui/session'?{admin:true,mfaEnabled:mfa,developmentRemoteHttp:dev,csrf:'test'}:{state:'inactive',trustConfigured:true,machineId:'a'.repeat(64),message:'No license'}));}''',[dev,mfa])
        page.add_script_tag(content=(src/'activation.js').read_text().replace('location.protocol',repr(scheme)))
        page.wait_for_function("document.getElementById('activation-state').textContent==='Not activated'")
        assert page.locator('#activation-submit').is_enabled()==allowed
        assert ('DEVELOPMENT ONLY' in page.locator('#activation-transport').inner_text())==(scheme=='http:' and dev)
        page.close()
        page=browser.new_page();page.set_content(files)
        page.evaluate('''([dev,mfa])=>{window.calls=0;window.fetch=async(path,opt)=>{if(path==='/ui/session')return new Response(JSON.stringify({admin:true,mfaEnabled:mfa,developmentRemoteHttp:dev,csrf:'test'}));window.calls++;const body=JSON.parse(opt.body);return new Response(JSON.stringify(body.action==='drives'?{roots:[{path:'',label:'Exchange',writable:false}],driveBrowsing:false}:{entries:[],truncated:false}));};}''',[dev,mfa])
        page.add_script_tag(content=(src/'files.js').read_text().replace('location.protocol',repr(scheme)))
        page.wait_for_function("document.getElementById('files-status').textContent!=='Checking access…' && document.getElementById('files-status').textContent!=='Reading authorized folder…'")
        assert page.evaluate('window.calls')==2*int(allowed and mfa)
        assert ('DEVELOPMENT ONLY' in page.locator('#files-transport').inner_text())==(scheme=='http:' and dev)
        page.close()
    browser.close()
print('PASS: V92 local HTTP opt-in/disabled, HTTPS, MFA and production guard source contracts; browser responses simulated.')
