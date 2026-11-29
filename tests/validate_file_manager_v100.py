"""Bounded multi-MiB transfer contracts and UI regression; native Windows tests pending."""
from pathlib import Path
import os,subprocess,xml.etree.ElementTree as ET
from playwright.sync_api import sync_playwright
r=Path(__file__).resolve().parents[1];s=r/'src'
web=(s/'Web.cs').read_text();http=(s/'Http.cs').read_text();broker=(r/'remote/FileExchange.cs').read_text();client=(s/'RemoteFileClient.cs').read_text();cfg=(s/'Config.cs').read_text();wizard=(r/'setup/wizard.ps1').read_text(encoding='utf-8-sig')
pre=web.split('req=Request.Read(stream,delegate(Request headers){',1)[1].split('});',1)[0]
for x in ['headers.Path!="/ui/files"','return 48*1024','ClientFirewall.Allows','HostAllowed','RemoteTransportAllowed','actor.IsAdmin','actor.MfaEnabled','actor.Csrf','ProductActivation.Allows(2)','requestRate.Allow(ip)','remoteTransferSlot.Wait(0)','((TransferLimit+2)/3)*4+16384']:
 assert x in pre,x
assert pre.index('actor.Csrf')<pre.index('remoteTransferSlot.Wait(0)')
assert 'if(fileSlot)remoteTransferSlot.Release()' in web
assert http.index('if(length>maxBody)')<http.index('new byte[length]')
assert 'RemoteTransferMiB=8' in cfg and 'c.RemoteTransferMiB<1||c.RemoteTransferMiB>16' in cfg
assert 'MaxUpload=16*1024*1024' in broker and 'MaxFileBytes=16*1024*1024' in client
assert 'MaxFrame=24*1024*1024' in broker and 'MaxFrame=24*1024*1024' in client
assert '((MaxUpload+2)/3)*4' in broker
assert 'uploadBytes.Length>TransferLimit' in web and 'bytes.Length>TransferLimit' in web
assert 'Math.Min(TransferLimit,Convert.ToInt32(fileResult["uploadLimit"]))' in web
assert 'EndpointProtection.CleanVerdict(uploadVerdict)' in web and 'beforeFileOperation' in web
assert 'RequireWritePath(relative)' in broker and 'CheckTransferAcl' in broker
assert 'id="RemoteTransferMiB"' in (s/'settings.html').read_text()
assert 'requireAdministrator' in (r/'setup/setup.manifest').read_text() and '-Verb RunAs' not in wizard
assert 'LINKSCOPE_WIZARD_LOG' in (r/'setup/Setup.cs').read_text()
assert not (s/'LicenseTrust.cs').exists()
subprocess.run(['node','--check',str(s/'files.js')],check=True)
subprocess.run(['node','--check',str(s/'app.js')],check=True)
html='<body data-page="files"><main class="files-workspace">'+(s/'files.html').read_text().split('<main class="files-workspace">',1)[1].split('</main>',1)[0]+'</main></body>'
js=(s/'files.js').read_text().replace('location.protocol',"'https:'")
mock=r'''()=>{window.calls=[];window.fetch=async (url,opt)=>{
 if(url==='/ui/session')return new Response(JSON.stringify({admin:true,mfaEnabled:true,csrf:'test'}));
 let b=JSON.parse(opt.body);window.calls.push({action:b.action,path:b.path,name:b.name,bytes:b.data?atob(b.data).length:0});
 const reply=v=>new Response(JSON.stringify(v));
 if(b.action==='drives')return reply({roots:[{path:'',label:'Exchange',writable:false},{path:'C:\\',label:'C: Local NTFS',writable:false},{path:'transfer:',label:'Transfer workspace (read/write)',writable:true}],driveBrowsing:true,uploadLimit:8388608,downloadLimit:8388608});
 if(b.action==='list')return reply({entries:[{name:'hello.txt',directory:false,size:5},{name:'large.bin',directory:false,size:9437184}],writable:b.path.startsWith('transfer:'),truncated:false});
 if(b.action==='download')return new Response('hello',{headers:{'Content-Type':'application/octet-stream'}});
 return reply({ok:true});
 };}'''
with sync_playwright() as pw:
 browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
 page=browser.new_page(viewport={'width':1197,'height':650})
 page.set_content(html)
 for f in ('app.css','users.css','theme.css','navigation.css','files.css'):page.add_style_tag(content=(s/f).read_text())
 page.evaluate(mock)
 page.evaluate("""()=>{window.XMLHttpRequest=class{constructor(){this.headers={};this.upload={};}open(method,url){this.method=method;this.url=url;}setRequestHeader(k,v){this.headers[k]=v;}async send(body){try{this.upload.onprogress?.({lengthComputable:true,loaded:body.length,total:body.length});this.upload.onload?.();const r=await window.fetch(this.url,{method:this.method,headers:this.headers,body});this.status=r.status;this.responseText=await r.text();this.onload?.();}catch(e){this.onerror?.();}}};}""")
 page.add_script_tag(content=js)
 page.wait_for_function("document.getElementById('files-status').textContent==='Folder read successfully.' && !document.getElementById('files-root').disabled")
 assert page.locator('#files-mkdir').is_disabled()
 page.locator('#local-file-input').set_input_files({'name':'test.json','mimeType':'application/json','buffer':b'a'*438886})
 assert page.get_by_role('checkbox',name='Select test.json',exact=True).is_checked()
 assert page.locator('#files-upload').is_disabled()
 page.click('#files-writable');page.wait_for_function("document.getElementById('files-mode').textContent==='Read / write' && !document.getElementById('files-upload').disabled")
 page.click('#files-upload');page.wait_for_function("document.getElementById('files-status').textContent==='Upload complete.'")
 assert any(c['action']=='upload' and c['bytes']==438886 for c in page.evaluate('window.calls'))
 page.locator('#local-file-input').set_input_files({'name':'two.bin','mimeType':'application/octet-stream','buffer':b'b'*(2*1024*1024)})
 page.click('#files-upload');page.wait_for_function("window.calls.some(x=>x.action==='upload' && x.bytes===2097152) && document.getElementById('files-status').textContent==='Upload complete.'")
 page.locator('#local-file-input').set_input_files({'name':'too-big.bin','mimeType':'application/octet-stream','buffer':b'b'*(9*1024*1024)})
 assert page.locator('#files-upload').is_disabled() and 'exceed' in page.locator('#files-action-note').inner_text()
 page.get_by_role('checkbox',name='Select hello.txt',exact=True).check()
 assert not page.locator('#files-rename').is_disabled() and not page.locator('#files-delete').is_disabled() and not page.locator('#files-download').is_disabled()
 page.get_by_role('checkbox',name='Select large.bin',exact=True).check()
 assert page.locator('#files-download').is_disabled()
 for width in (1197,1920,768,390):
  page.set_viewport_size({'width':width,'height':700});page.wait_for_timeout(100)
  assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+2'),width
 browser.close()
print('PASS: V100 bounded transfer security source checks, elevation manifest, selected-file actions, 428.6 KiB and 2 MiB upload payloads, oversize refusal, responsive layout (mocked transport).')
