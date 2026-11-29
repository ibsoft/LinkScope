"""V91 read-only exchange regression, updated for V96 dual-pane protocol. No native IPC execution."""
from pathlib import Path
import subprocess,os,re,xml.etree.ElementTree as ET
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1];src=root/'src'
web=(src/'Web.cs').read_text();server=(root/'remote/FileExchange.cs').read_text();client=(src/'RemoteFileClient.cs').read_text();setup=(root/'setup/RemoteSetup.cs').read_text();http=(src/'Http.cs').read_text()
route=web.split('if(r.Path=="/ui/files")',1)[1].split('lock(mutation)',1)[0]
for fragment in ['!RemoteTransportAllowed(ip)','!session.IsAdmin','!session.MfaEnabled','!Program.ServiceMode','session.ConsumeMutation','ProductActivation.Allows(2)','UserAudit.Write','RemoteFileClient.Request','liveSession','Attachment=true']:
 assert fragment in route,fragment
assert web.index('X-CSRF-Token')<web.index('if(r.Path=="/ui/files")')
assert route.index('UserAudit.Write')<route.index('RemoteFileClient.Request')<route.index('liveSession')
assert '"/ui/files"' not in web.split('ViewerReads=',1)[1].split(';',1)[0]
for fragment in ['Entitlements.Check()','(e.Features&2)==0','WellKnownSidType.NetworkSid','id.Groups.Contains(coreSid)','new WindowsPrincipal(id).IsInRole(coreSid)','CheckRootAcl(Root,true)' ,'AreAccessRulesProtected','GetFileInformationByHandle','GetFinalPathNameByHandleW','info.Links!=1','0x02200000','name==".."','name.Contains(":")','MaxFile=16*1024*1024','MaxEntries=500','DriveType.Fixed','DriveFormat=="NTFS"','ReadFrame(pipe,MaxFrame)']:
 assert fragment in server,fragment
assert 'if(mutation)RequireWritePath(relative)' in server and 'WritableRoot(path)==null' in server and 'Process.Start' not in server
assert 'GetNamedPipeServerProcessId' in client and 'peer!=expected||peer!=ServicePid()' in client and 'Slot.Wait(0)' in client
assert 'Content-Disposition: attachment' in http and 'application/octet-stream' in route
assert 'ProvisionFileExchange(log)' in setup and 'LinkScopeFileExchange' in setup and 'FileSystemRights.ReadAndExecute' in setup
ns={'m':'http://schemas.microsoft.com/developer/msbuild/2003'}
for project,files in [('LinkScope.csproj',['src\\RemoteFileClient.cs','src\\files.html','src\\files.js','src\\files.css']),('remote/LinkScope.RemoteService.csproj',['FileExchange.cs'])]:
 tree=ET.parse(root/project); names={n.get('Include') for n in tree.iter() if n.get('Include')};assert set(files)<=names
subprocess.run(['node','--check',str(src/'files.js')],check=True)
html='<main>'+ (src/'files.html').read_text().split('<main class="files-workspace">',1)[1].split('</main>',1)[0]+'</main>'
js=(src/'files.js').read_text().replace("location.protocol!=='https:'",'false')
with sync_playwright() as pw:
 browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
 page=browser.new_page(accept_downloads=True);page.set_content(html)
 page.evaluate('''()=>{window.calls=[];window.deny=false;window.fetch=async(path,opt)=>{if(path==='/ui/session')return new Response(JSON.stringify({admin:true,mfaEnabled:true,csrf:'test'}));let body=JSON.parse(opt.body);window.calls.push({body,headers:opt.headers});if(window.deny)return new Response(JSON.stringify({error:'License invalid'}),{status:403});if(body.action==='drives')return new Response(JSON.stringify({roots:[{path:'',label:'Exchange',writable:false}],driveBrowsing:false}));if(body.action==='download')return new Response('harmless file',{headers:{'Content-Type':'application/octet-stream'}});return new Response(JSON.stringify({entries:body.path?[{name:'readme.txt',directory:false}]:[{name:'Docs',directory:true},{name:'<img src=x onerror=alert(1)>',directory:false},{name:'Blocked',directory:true,blocked:true}],truncated:false,writable:false}));};}''')
 page.add_script_tag(content=js);page.wait_for_function("document.getElementById('files-status').textContent==='Folder read successfully.' && !document.getElementById('files-root').disabled")
 assert page.locator('#files-rows img').count()==0 and '<img' in page.locator('#files-rows').inner_text()
 assert page.get_by_role('checkbox',name='Select Blocked',exact=True).is_disabled()
 assert page.locator('#files-mkdir').is_disabled() and page.locator('#files-upload').is_disabled()
 page.locator('#files-rows').get_by_role('button',name='Docs',exact=True).click();page.wait_for_function("document.getElementById('files-path').textContent.endsWith('Docs') && !document.getElementById('files-root').disabled")
 page.get_by_role('checkbox',name='Select readme.txt',exact=True).check()
 with page.expect_download() as dl:page.click('#files-download')
 assert dl.value.suggested_filename=='readme.txt'
 page.wait_for_function("document.getElementById('files-status').textContent==='Request browser download complete.'")
 page.click('#files-up');page.wait_for_function("document.getElementById('files-path').textContent==='Exchange root' && !document.getElementById('files-root').disabled")
 page.evaluate('window.deny=true');page.click('#files-refresh');page.wait_for_function("document.getElementById('files-status').textContent==='License invalid'")
 assert page.locator('#files-rows .fm-row').count()==0
 calls=page.evaluate('window.calls');assert len(calls)==6 and all(c['headers']['X-CSRF-Token']=='test' and re.fullmatch('[a-f0-9]{32}',c['headers']['X-Request-Nonce']) for c in calls)
 assert len({c['headers']['X-Request-Nonce'] for c in calls})==6
 assert calls[3]['body']=={'action':'download','path':'Docs\\readme.txt'}
 # MFA gate before contacting service.
 page=browser.new_page();page.set_content(html);page.evaluate("()=>{window.calls=0;window.fetch=async()=>{window.calls++;return new Response(JSON.stringify({admin:true,mfaEnabled:false,csrf:'test'}));}}")
 page.add_script_tag(content=js);page.wait_for_function("document.getElementById('files-status').textContent.includes('enrolled MFA')");assert page.evaluate('window.calls')==1
 browser.close()
print('PASS: V91 file exchange source contracts and Chromium browse/download/denial/MFA/nonce/XSS tests with simulated responses.')
