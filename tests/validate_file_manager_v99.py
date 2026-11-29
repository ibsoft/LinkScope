"""V99 modal, directory target, and safe visual editor regression; mocked browser API."""
from pathlib import Path
import os,re,subprocess,base64
from playwright.sync_api import sync_playwright
r=Path(__file__).resolve().parents[1];s=r/'src'
web=(s/'Web.cs').read_text();server=(r/'remote/FileExchange.cs').read_text();client=(s/'RemoteFileClient.cs').read_text();setup=(r/'setup/RemoteSetup.cs').read_text()
route=web.split('if(r.Path=="/ui/files")',1)[1].split('lock(mutation)',1)[0]
for x in ['!session.IsAdmin','!session.MfaEnabled','!RemoteTransportAllowed(ip)','session.ConsumeMutation','ProductActivation.Allows(2)','UserAudit.Write','ClamUpdateWorker.VerifyScanServiceOwner','EndpointProtection.CleanVerdict','beforeFileOperation','liveSession','Attachment=true']:
 assert x in route,x
assert route.index('EndpointProtection.CleanVerdict')<route.index('RemoteFileClient.Request')
for x in ['WellKnownSidType.NetworkSid','id.Groups.Contains(coreSid)','ReadAllFixedDrives','EnableTransferWrites','if(mutation)RequireWritePath(relative)','CheckRootAcl(Root,true)','CheckTransferAcl','GetFileInformationByHandleEx','GetFinalPathNameByHandleW','info.Links!=1','0x02200000','name==".."','name.Contains(":")','QueryDosDeviceW','PrivatePath','SetRenameInformation','FileMode.CreateNew','RenameHandle','Absent(itemPath)','Only empty directories can be deleted','ReadFrame(pipe,MaxFrame)']:
 assert x in server,x
assert 'FileSystemRights.Modify' in setup and 'ProvisionTransferWorkspace(log)' in setup
assert 'GetNamedPipeServerProcessId' in client and 'Slot.Wait(0)' in client
assert not (s/'LicenseTrust.cs').exists()
subprocess.run(['node','--check',str(s/'files.js')],check=True)
html='<body data-page="files"><main class="files-workspace">'+(s/'files.html').read_text().split('<main class="files-workspace">',1)[1].split('</main>',1)[0]+'</main></body>'
js=(s/'files.js').read_text().replace('location.protocol',"'https:'")
mock=r'''()=>{window.calls=[];window.deny=false;window.blockUpload=false;window.fetch=async (url,opt)=>{
 if(url==='/ui/session')return new Response(JSON.stringify({admin:true,mfaEnabled:true,csrf:'test'}));
 let b=JSON.parse(opt.body);window.calls.push({b,h:opt.headers});
 if(window.deny)return new Response(JSON.stringify({error:'License invalid'}),{status:403});
 const reply=v=>new Response(JSON.stringify(v));
 if(b.action==='drives')return reply({roots:[{path:'',label:'Exchange',writable:false},{path:'C:\\',label:'C: Local NTFS',writable:false},{path:'transfer:',label:'Transfer workspace',writable:true}],driveBrowsing:true,uploadLimit:24576,downloadLimit:4194304});
 if(b.action==='list'&&b.path==='')return reply({ok:false,error:'Exchange root contains an unexpected account in its NTFS permissions.'});
 if(b.action==='list')return reply({entries:[{name:'Docs',directory:true},{name:'hello.txt',directory:false,size:5},{name:'page.html',directory:false,size:12},{name:'<img src=x onerror=alert(1)>',directory:false,size:3},{name:'Linked',directory:true,blocked:true}],writable:b.path.startsWith('transfer:'),truncated:false});
 if(b.action==='download')return new Response(window.fileContent||'hello',{headers:{'Content-Type':'application/octet-stream'}});
 if(b.action==='upload'&&window.blockUpload)return new Response(JSON.stringify({error:'Upload blocked by antivirus'}),{status:409});
 return reply({ok:true});
 };}'''
with sync_playwright() as pw:
 browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
 page=browser.new_page(viewport={'width':1366,'height':900},accept_downloads=True)
 page.set_content(html)
 for f in ('app.css','users.css','theme.css','navigation.css','files.css'):page.add_style_tag(content=(s/f).read_text())
 page.evaluate(mock)
 page.evaluate("""()=>{if(!crypto.subtle)Object.defineProperty(crypto,'subtle',{value:{digest:async()=>new Uint8Array(32).buffer}});window.saved=[];const folder=(name,children=[])=>({name,kind:'directory',async *entries(){for(const h of children)yield[h.name,h];},async getFileHandle(n,o){if(!o?.create)throw new DOMException('Missing','NotFoundError');return {async createWritable(){return {async write(blob){window.saved.push({folder:name,name:n,content:await blob.text()});},async close(){},async abort(){}};}};}});window.localFolder=folder('Local',[folder('Target')]);Object.defineProperty(window,'showDirectoryPicker',{configurable:true,value:async()=>window.localFolder});}""")
 page.add_script_tag(content=js)
 page.wait_for_function("document.getElementById('files-status').textContent==='Folder read successfully.' && !document.getElementById('files-root').disabled")
 assert page.locator('#files-mkdir').is_disabled()
 page.click('#files-writable');page.wait_for_function("document.getElementById('files-mode').textContent==='Read / write' && !document.getElementById('files-mkdir').disabled")
 page.on('dialog',lambda dialog:(_ for _ in ()).throw(AssertionError('Unexpected JS browser dialog')))
 page.click('#local-pick-files');assert page.locator('#fm-picker').is_visible();page.click('#fm-picker-cancel')
 def drop(target):
  page.evaluate("""target=>{const dt=new DataTransfer();const row=Array.from(document.querySelectorAll('#files-rows .fm-row')).find(x=>x.querySelector('.fm-name').textContent==='hello.txt');row.dispatchEvent(new DragEvent('dragstart',{dataTransfer:dt,bubbles:true,cancelable:true}));document.querySelector(target).dispatchEvent(new DragEvent('drop',{dataTransfer:dt,bubbles:true,cancelable:true}));}""",target)
 drop('#local-rows');page.locator('#fm-dialog').wait_for(state='visible');assert 'no file was downloaded' in page.locator('#fm-dialog-message').inner_text();page.click('#fm-dialog-ok');assert not any(c['b']['action']=='download' for c in page.evaluate('window.calls'))
 page.click('#local-select');page.locator('#fm-picker').wait_for(state='visible');page.click('#fm-picker-ok');page.locator('#local-rows [data-folder="Target"]').wait_for()
 drop('#local-rows [data-folder="Target"]');page.locator('#fm-dialog').wait_for(state='visible');assert 'Target' in page.locator('#fm-dialog-message').inner_text();page.click('#fm-dialog-ok');page.wait_for_function("window.saved.length===1 && document.getElementById('files-status').textContent==='Download complete.'")
 assert page.evaluate('window.saved')==[{'folder':'Target','name':'hello.txt','content':'hello'}]
 page.evaluate("window.fileContent='<p>Hello</p>'")
 page.get_by_role('checkbox',name='Select page.html',exact=True).check();page.click('#files-edit');page.locator('#fm-editor').wait_for(state='visible');page.click('#fm-editor-visual');assert page.locator('#fm-rich').is_visible() and page.locator('#fm-rich').inner_text()=='Hello';page.locator('#fm-rich').fill('Edited');page.click('#fm-dialog-ok');page.wait_for_function("document.getElementById('files-status').textContent==='Save edit complete.'")
 page.evaluate("window.fileContent='<img src=x onerror=alert(1)>'")
 page.get_by_role('checkbox',name='Select page.html',exact=True).check();page.click('#files-edit');page.locator('#fm-editor').wait_for(state='visible');page.click('#fm-editor-visual');assert 'supports simple HTML' in page.locator('#fm-dialog-error').inner_text();assert not page.locator('#fm-rich').is_visible();assert page.locator('#fm-rich img').count()==0;page.click('#fm-dialog-cancel')
 page.evaluate("Object.defineProperty(window,'showDirectoryPicker',{configurable:true,value:undefined})");page.click('#local-select');page.locator('#fm-picker').wait_for(state='visible');assert 'read-only' in page.locator('#fm-picker-message').inner_text();page.click('#fm-picker-cancel')
 browser.close()
print('PASS: V99 writable shortcut, local chooser modal, no silent drag download fallback, selected nested directory destination, visual HTML editing and unsafe markup refusal (mocked).')
