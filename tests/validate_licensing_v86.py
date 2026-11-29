"""Portable integration contracts and browser UI tests with simulated API responses.
This does not execute C# or validate Windows DPAPI/CSP; run the publisher native self-test separately.
"""
from pathlib import Path
import re, subprocess, os, xml.etree.ElementTree as ET
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1];src=root/'src'
web=(src/'Web.cs').read_text();fmt=(src/'LicenseFormat.cs').read_text();act=(src/'ProductActivation.cs').read_text()
# Publisher-specific public trust source is deliberately excluded from update archives.
# Validate the build wiring below without requiring or inspecting the publisher key.
assert web.index('if(!session.IsAdmin&&!ViewerAllowed')<web.index('session.ConsumeMutation',web.index('if(!session.IsAdmin&&!ViewerAllowed'))<web.index('if(r.Path=="/ui/activation")')
route=web.split('if(r.Path=="/ui/activation")',1)[1].split('if(!post&&(r.Path=="/users"',1)[0]
assert 'if(!session.IsAdmin)Deny()' in route and 'if(!RemoteTransportAllowed(ip))' in route and route.index('Reauthenticate(session')<route.index('ProductActivation.Activate')
assert 'SaveLicense(token.Trim())' in act and act.index('claims=Validate')<act.index('SaveLicense(token.Trim())')
assert 'rsa.VerifyData(data,SignatureAlgorithm,sig)' in fmt and 'nowUtc>=c.Expires' in fmt and 'nowUtc<c.Issued' in fmt and 'c.Machine,machine,StringComparison.Ordinal' in fmt
assert 'remoteModuleInstalled=false' in act and 'catch(Exception){return false;}' in act
assert '"/activation"' not in web.split('ViewerReads=',1)[1].split(';',1)[0]
assert all('ProductActivation' not in (src/f).read_text() for f in ['EndpointProtection.cs','EndpointResponse.cs','UsnJournal.cs','WebServerProtection.cs','Program.cs'])
xml=ET.parse(root/'LinkScope.csproj');ns={'m':'http://schemas.microsoft.com/developer/msbuild/2003'}
items={n.get('Include') for n in xml.findall('.//m:EmbeddedResource',ns)}
for f in ['activation.html','activation.js']:
 assert 'src\\'+f in items and '/resource:src\\'+f+','+f in (root/'Build.cmd').read_text()
assert all('src\\'+f in {n.get('Include') for n in xml.findall('.//m:Compile',ns)} for f in ['LicenseFormat.cs','LicenseTrust.cs','ProductActivation.cs'])
subprocess.run(['node','--check',str(src/'activation.js')],check=True)
html='<main>'+ (src/'activation.html').read_text().split('<main>',1)[1].split('</main>',1)[0]+'</main>'
js=(src/'activation.js').read_text()
with sync_playwright() as pw:
 browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
 page=browser.new_page();page.set_content(html)
 page.evaluate('''()=>{window.calls=[];window.reply={state:'unconfigured',trustConfigured:false,machineId:'a'.repeat(64),message:'Publisher key not configured'};window.fetch=async(path,opt)=>{window.calls.push({path,method:opt.method,headers:opt.headers,body:opt.body});return new Response(JSON.stringify(path==='/ui/session'?{admin:true,mfaEnabled:true,csrf:'test'}:window.reply));};}''')
 # Simulate the HTTPS transport condition only; actual transport is checked in Windows.
 page.add_script_tag(content=js.replace("location.protocol==='https:'",'true').replace("location.protocol!=='https:'",'false'))
 page.wait_for_function("document.getElementById('activation-state').textContent==='Publisher key not configured'")
 assert page.locator('#activation-submit').is_disabled()
 page.evaluate("window.reply={state:'inactive',trustConfigured:true,machineId:'a'.repeat(64),message:'No license'}")
 page.click('#activation-refresh');page.wait_for_function("!document.getElementById('activation-submit').disabled")
 assert page.locator('#activation-otp').is_visible()
 page.fill('#activation-token','synthetic-test-token');page.fill('#activation-password','synthetic-test-password');page.fill('#activation-otp','123456')
 page.evaluate("window.reply={state:'valid',trustConfigured:true,machineId:'a'.repeat(64),licenseId:'test',customer:'<img src=x onerror=alert(1)>',remoteDesktop:true,fileManager:false,maxConcurrentSessions:2,message:'License verified'}")
 page.click('#activation-submit');page.wait_for_function("document.getElementById('activation-state').textContent==='Verified license'")
 assert page.locator('#activation-customer').inner_text()=='<img src=x onerror=alert(1)>' and page.locator('#activation-customer img').count()==0
 assert page.locator('#activation-desktop').inner_text()=='Licensed · not available yet' and page.locator('#activation-password').input_value()==''
 post=page.evaluate("window.calls.filter(c=>c.method==='POST')[0]");assert post['headers']['X-CSRF-Token']=='test' and re.fullmatch('[a-f0-9]{32}',post['headers']['X-Request-Nonce'])
 browser.close()
print('PASS: activation source contracts, project wiring, browser status/CSRF/nonce/text rendering using simulated HTTPS and API responses. Native cryptography and Windows service tests not executed.')
