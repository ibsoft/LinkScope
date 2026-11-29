"""V96 browser contract and layout tests; mocked API responses, not native Windows tests."""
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
 if(b.action==='list')return reply({entries:[{name:'Docs',directory:true},{name:'hello.txt',directory:false,size:5},{name:'<img src=x onerror=alert(1)>',directory:false,size:3},{name:'Linked',directory:true,blocked:true}],writable:b.path.startsWith('transfer:'),truncated:false});
 if(b.action==='download')return new Response('hello',{headers:{'Content-Type':'application/octet-stream'}});
 if(b.action==='upload'&&window.blockUpload)return new Response(JSON.stringify({error:'Upload blocked by antivirus'}),{status:409});
 return reply({ok:true});
 };}'''
with sync_playwright() as pw:
 browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
 for width in (390,768,1366,1920):
  page=browser.new_page(viewport={'width':width,'height':900},accept_downloads=True)
  page.set_content(html)
  for f in ('app.css','users.css','theme.css','navigation.css','files.css'):page.add_style_tag(content=(s/f).read_text())
  page.evaluate(mock)
  page.evaluate("""()=>{window.XMLHttpRequest=class{constructor(){this.headers={};this.upload={};}open(method,url){this.method=method;this.url=url;}setRequestHeader(k,v){this.headers[k]=v;}async send(body){try{this.upload.onprogress?.({lengthComputable:true,loaded:body.length,total:body.length});this.upload.onload?.();const r=await window.fetch(this.url,{method:this.method,headers:this.headers,body});this.status=r.status;this.responseText=await r.text();this.onload?.();}catch(e){this.onerror?.();}}};}""")
  # Network navigation is blocked in the test environment; about:blank lacks WebCrypto.subtle.
  # Supply the known SHA-256 test vector only, not a general crypto implementation.
  page.evaluate("""()=>{if(!crypto.subtle)Object.defineProperty(crypto,'subtle',{value:{digest:async(algorithm,bytes)=>{if(algorithm!=='SHA-256'||new TextDecoder().decode(bytes)!=='hello')throw Error('Unexpected test hash input');return Uint8Array.from('2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'.match(/../g),x=>parseInt(x,16)).buffer;}}});}""")
  page.add_script_tag(content=js)
  page.wait_for_function("document.getElementById('files-status').textContent==='Folder read successfully.' && !document.getElementById('files-root').disabled")
  # V97 starts directly on the system drive, not the legacy exchange folder.
  assert page.locator('#files-root').input_value()=='C:\\'
  assert page.evaluate('window.calls[1].b.path')=='C:\\'
  assert page.locator('#files-rows img').count()==0 and '<img' in page.locator('#files-rows').inner_text()
  assert page.get_by_role('checkbox',name='Select Linked',exact=True).is_disabled()
  assert page.locator('#files-mkdir').is_disabled() and page.locator('#files-upload').is_disabled()
  assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+1'),width
  assert page.locator(".fm-status").count()==0
  assert not page.locator(".fm-history").evaluate("el=>el.open")
  if width>540:assert page.locator("#files-rows").bounding_box()["height"]>350, width
  a,b=[page.locator('.fm-pane').nth(i).bounding_box() for i in range(2)]
  if width>540:assert abs(a['width']-b['width'])<3 and abs(a['y']-b['y'])<3,(width,a,b)
  else:assert b['y']>a['y'],(a,b)
  if width!=1366:page.close();continue
  # Explicit selection survives refresh even when the exchange ACL is rejected.
  page.select_option('#files-root','');page.wait_for_function("document.getElementById('files-status').textContent.includes('unexpected account') && !document.getElementById('files-root').disabled")
  page.click('#files-refresh');page.wait_for_function("document.getElementById('files-status').textContent.includes('unexpected account') && !document.getElementById('files-root').disabled")
  assert page.locator('#files-root').input_value()==''
  page.select_option('#files-root','C:\\')
  page.wait_for_function("document.getElementById('files-path').textContent==='C:\\\\' && !document.getElementById('files-root').disabled")
  page.locator('#files-rows').get_by_role('button',name='Docs',exact=True).click();page.wait_for_function("document.getElementById('files-path').textContent.endsWith('Docs') && !document.getElementById('files-root').disabled")
  page.click('#files-up');page.wait_for_function("document.getElementById('files-path').textContent==='C:\\\\' && !document.getElementById('files-root').disabled")
  page.get_by_role('checkbox',name='Select hello.txt',exact=True).check()
  assert page.locator('#files-delete').is_disabled() and page.locator('#files-rename').is_disabled()
  with page.expect_download() as dl:page.click('#files-download')
  assert dl.value.suggested_filename=='hello.txt'
  page.wait_for_function("document.getElementById('files-status').textContent==='Request browser download complete.'")
  page.click('#files-copy');page.select_option('#files-root','transfer:');page.wait_for_function("document.getElementById('files-mode').textContent==='Read / write' && !document.getElementById('files-paste').disabled")
  page.click('#files-paste');page.wait_for_function("document.getElementById('files-status').textContent==='Copy complete.'")
  page.locator('#local-file-input').set_input_files({'name':'test.txt','mimeType':'text/plain','buffer':b'hello'})
  page.get_by_role('checkbox',name='Select test.txt',exact=True).check();page.click('#files-upload');page.wait_for_function("document.getElementById('files-status').textContent==='Upload complete.'")
  page.on('dialog',lambda dialog:(_ for _ in ()).throw(AssertionError('Unexpected browser dialog')))
  page.click('#files-mkdir');page.fill('#fm-dialog-field','NewFolder');page.click('#fm-dialog-ok');page.wait_for_function("document.getElementById('files-status').textContent==='Create folder complete.'")
  page.get_by_role('checkbox',name='Select hello.txt',exact=True).check();page.click('#files-rename');page.fill('#fm-dialog-field','Renamed.txt');page.click('#fm-dialog-ok');page.wait_for_function("document.getElementById('files-status').textContent==='Rename complete.'")
  page.get_by_role('checkbox',name='Select hello.txt',exact=True).check();page.click('#files-cut');page.locator('#files-rows').get_by_role('button',name='Docs',exact=True).click();page.wait_for_function("!document.getElementById('files-paste').disabled")
  page.click('#files-paste');page.wait_for_function("document.getElementById('files-status').textContent==='Move complete.'")
  page.get_by_role('checkbox',name='Select hello.txt',exact=True).check();page.click('#files-delete');page.click('#fm-dialog-ok');page.wait_for_function("document.getElementById('files-status').textContent==='Delete complete.'")
  page.get_by_role('checkbox',name='Select hello.txt',exact=True).check()
  page.click('#files-edit');page.locator('#fm-editor').wait_for(state='visible');assert page.locator('#fm-editor').input_value()=='hello';page.fill('#fm-editor','edited');page.click('#fm-dialog-ok');page.wait_for_function("document.getElementById('files-status').textContent==='Save edit complete.'")
  page.evaluate("""()=>{const dt=new DataTransfer();dt.items.add(new File(['drop'],'dropped.txt',{type:'text/plain'}));const pane=document.getElementById('files-rows');pane.dispatchEvent(new DragEvent('dragover',{dataTransfer:dt,bubbles:true,cancelable:true}));pane.dispatchEvent(new DragEvent('drop',{dataTransfer:dt,bubbles:true,cancelable:true}));}""")
  page.locator('#fm-dialog').wait_for(state='visible');page.click('#fm-dialog-ok');page.wait_for_function("document.getElementById('files-status').textContent==='Upload complete.'")
  page.evaluate('window.blockUpload=true');page.click('#files-upload');page.wait_for_function("document.getElementById('files-status').textContent==='Upload blocked by antivirus'")
  page.locator('#fm-dialog').wait_for(state='visible');page.click('#fm-dialog-ok');
  calls=page.evaluate('window.calls');assert all(re.fullmatch('[a-f0-9]{32}',x['h']['X-Request-Nonce']) and x['h']['X-CSRF-Token']=='test' for x in calls)
  assert len({x['h']['X-Request-Nonce'] for x in calls})==len(calls)
  assert any(x['b']=={'action':'upload','path':'transfer:','name':'test.txt','data':base64.b64encode(b'hello').decode()} for x in calls)
  assert any(x['b']['action']=='edit' and x['b']['target']=='2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824' and x['b']['data']=='ZWRpdGVk' for x in calls)
  assert any(x['b']['action']=='upload' and x['b'].get('name')=='dropped.txt' for x in calls)
  assert any(x['b']=={'action':'move','path':'transfer:\\hello.txt','target':'transfer:\\Docs'} for x in calls)
  page.evaluate('window.deny=true');page.click('#files-refresh');page.wait_for_function("document.getElementById('files-status').textContent==='License invalid'")
  assert page.locator('#files-mkdir').is_disabled() and page.locator('#files-download').is_disabled() and page.locator('#files-upload').is_disabled()
  page.close()
 browser.close()
print('PASS: V96 source contracts and mocked browser drive navigation, blocked rows, local selection, download, copy, upload, create, rename, cut/move, delete, refusal, replay nonces, and layout at 390/768/1366/1920 px.')
