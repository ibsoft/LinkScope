"""Simulated browser upload progress, Firefox-compatible folder input and remote move UI.
Mock server; does not execute Windows service or antivirus."""
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
import json,base64,time,tempfile,os,subprocess
from playwright.sync_api import sync_playwright
r=Path(__file__).resolve().parents[1];s=r/'src'
html='<body data-page="files"><main class="files-workspace">'+(s/'files.html').read_text().split('<main class="files-workspace">',1)[1].split('</main>',1)[0]+'</main></body>'
css=''.join((s/f).read_text() for f in ('app.css','users.css','theme.css','navigation.css','files.css'))
js=(s/'files.js').read_text();calls=[]
mock=r"""()=>{window.calls=[];window.collision=false;if(!crypto.subtle)Object.defineProperty(crypto,'subtle',{value:{digest:async()=>new Uint8Array(32).buffer}});window.showDirectoryPicker=undefined;window.fetch=async (url,opt)=>{
 if(url==='/ui/session')return new Response(JSON.stringify({admin:true,mfaEnabled:true,csrf:'test',developmentRemoteHttp:true}));
 let b=JSON.parse(opt.body);window.calls.push(b);let v={ok:true};
 if(b.action==='drives')v={ok:true,roots:[{path:'C:\\',label:'C:',displayPath:'C:\\',writable:false},{path:'transfer:',label:'Transfer workspace',displayPath:'C:\\ProgramData\\LinkScopeFileTransfers',writable:true}],uploadLimit:8388608,downloadLimit:8388608};
 if(b.action==='download')return new Response(new ReadableStream({start(c){c.enqueue(new Uint8Array([1,2]));setTimeout(()=>{c.enqueue(new Uint8Array([3,4,5]));c.close();},350);}}),{headers:{'Content-Type':'application/octet-stream','Content-Length':'5'}});
 if(b.action==='list')v={ok:true,entries:[{name:'Alpha',directory:true},{name:'Beta',directory:true},{name:'hello.txt',directory:false,size:5}],writable:b.path.startsWith('transfer:'),displayPath:b.path.replace('transfer:','C:\\ProgramData\\LinkScopeFileTransfers')};
 return new Response(JSON.stringify(v));};
 window.XMLHttpRequest=class {constructor(){this.upload={};this.headers={};}open(method,url){this.url=url;}setRequestHeader(k,v){this.headers[k]=v;}send(body){if(this.headers['X-CSRF-Token']!=='test'||this.headers['X-Request-Nonce'].length!==32)throw Error('missing auth headers');const req=JSON.parse(body);window.calls.push(req);this.upload.onprogress({lengthComputable:true,loaded:body.length/2,total:body.length});setTimeout(()=>{this.upload.onprogress({lengthComputable:true,loaded:body.length,total:body.length});this.upload.onload();},100);setTimeout(()=>{this.status=window.collision&&req.action==='upload'?409:200;this.responseText=this.status===409?JSON.stringify({ok:false,error:'Destination already exists. Overwriting is not allowed.'}):'{"ok":true}';this.onload();},800);}};}"""
try:
 with tempfile.TemporaryDirectory() as td,sync_playwright() as pw:
  root=Path(td)/'Documents';(root/'Reports').mkdir(parents=True);(root/'Reports'/'test.txt').write_bytes(b'x'*438886)
  browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu']);page=browser.new_page(viewport={'width':1366,'height':768});page.set_content(html);page.add_style_tag(content=css);page.evaluate(mock);page.add_script_tag(content=js.replace('location.protocol',"'https:'"));page.wait_for_function("document.querySelector('#files-status').textContent==='Folder read successfully.'")
  assert page.locator('#files-path').inner_text()=='C:\\'
  page.click('#local-select');assert page.locator('#fm-picker').is_visible();assert 'read-only' in page.locator('#fm-picker-message').inner_text();page.click('#fm-picker-cancel')
  page.locator('#local-folder-input').set_input_files(str(root));assert page.locator('#local-path').inner_text()=='Documents';page.get_by_role('button',name='Reports',exact=True).click();assert page.locator('#local-path').inner_text()=='Documents/Reports';page.get_by_role('checkbox',name='Select test.txt').check()
  page.click('#files-writable');page.wait_for_function("document.querySelector('#files-mode').textContent==='Read / write' && !document.querySelector('#files-upload').disabled");assert page.locator('#files-path').inner_text()=='C:\\ProgramData\\LinkScopeFileTransfers'
  page.click('#files-upload');page.wait_for_function("document.querySelector('#fm-progress-label').textContent.includes('awaiting scan and save')");assert not page.locator('#fm-progress-bar').get_attribute('value');page.wait_for_function("document.querySelector('#files-status').textContent==='Upload complete.'");assert page.locator('#fm-progress-label').inner_text()=='Saved and verified: test.txt';assert page.locator('#fm-progress').is_visible();assert not page.locator('#fm-transfer-close').is_disabled();assert len(base64.b64decode(next(x for x in page.evaluate('window.calls') if x['action']=='upload')['data']))==438886
  page.click('#fm-transfer-close');assert page.locator('#local-refresh svg').count()==1 and page.locator('#files-refresh svg').count()==1
  page.click('#local-refresh');assert page.locator('#fm-picker').is_visible();assert 'reselect the same folder' in page.locator('#fm-picker-message').inner_text();page.click('#fm-picker-cancel');assert page.locator('#local-path').inner_text()=='Documents/Reports'
  page.click('#local-refresh');page.evaluate("document.querySelector('#local-folder-input').click=()=>{}");page.click('#fm-picker-ok');(root/'Reports'/'new.txt').write_text('new content');page.locator('#local-folder-input').set_input_files(str(root));assert page.locator('#local-path').inner_text()=='Documents/Reports';assert page.get_by_role('checkbox',name='Select new.txt').count()==1;page.get_by_role('checkbox',name='Select test.txt').check()
  page.evaluate('window.collision=true');page.click('#files-upload');page.wait_for_function("document.querySelector('#fm-dialog-title').textContent==='Replace existing file?' && document.querySelector('#fm-dialog').open");page.click('#fm-dialog-cancel');page.wait_for_function("!document.querySelector('#fm-transfer-close').disabled");assert 'not replaced' in page.locator('#fm-transfer-result').inner_text();assert not any(x['action']=='replace' for x in page.evaluate('window.calls'));page.click('#fm-transfer-close')
  page.click('#files-upload');page.wait_for_function("document.querySelector('#fm-dialog-title').textContent==='Replace existing file?' && document.querySelector('#fm-dialog').open");page.click('#fm-dialog-ok');page.wait_for_function("!document.querySelector('#fm-transfer-close').disabled");assert any(x['action']=='replace' and len(x['target'])==64 and x['path']=='transfer:\\test.txt' for x in page.evaluate('window.calls'));page.click('#fm-transfer-close');page.evaluate('window.collision=false');page.click('#files-refresh');page.wait_for_function("document.querySelector('#files-status').textContent==='Folder read successfully.'")
  page.get_by_role('checkbox',name='Select hello.txt').check();page.click('#files-download');page.wait_for_function("document.querySelector('#fm-progress-label').textContent==='Receiving file…'");assert page.locator('#fm-progress').is_visible();page.wait_for_function("!document.querySelector('#fm-transfer-close').disabled");assert 'Local save is not verified' in page.locator('#fm-transfer-result').inner_text();page.click('#fm-transfer-close');page.get_by_role('checkbox',name='Select hello.txt').uncheck()
  page.locator('#files-rows .fm-row').filter(has_text='Alpha').drag_to(page.locator('#files-rows .fm-row').filter(has_text='Beta'));page.wait_for_function("document.querySelector('#fm-dialog').open");assert 'Move' in page.locator('#fm-dialog-title').inner_text();page.locator('#fm-dialog-ok').click();page.wait_for_function("document.querySelector('#files-status').textContent==='Move complete.'");assert any(x['action']=='move' and x['path']=='transfer:\\Alpha' and x['target']=='transfer:\\Beta' for x in page.evaluate('window.calls'))
  for w,h in [(1920,1080),(1366,768),(1197,650),(768,900),(390,844)]:
   page.set_viewport_size(dict(width=w,height=h));assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+2'),w
  browser.close()
finally:pass
assert 'displayPath=current' in (r/'remote/FileExchange.cs').read_text()
assert not (s/'LicenseTrust.cs').exists()
assert 'fileInput.action=="replace"' in (s/'Web.cs').read_text()
assert 'case "replace":case "edit"' in (s/'RemoteFileClient.cs').read_text()
assert 'Hash(original)!=target' in (r/'remote/FileExchange.cs').read_text()
assert 'File.Replace(temporary,itemPath,backup,false)' in (r/'remote/FileExchange.cs').read_text()
subprocess.run(['node','--check',str(s/'files.js')],check=True)
print('PASS: refreshed folder preserves relative path and detects new files; simulated XHR upload, waiting state, confirmed response, path navigation, simulated Firefox folder fallback, remote folder move UI, responsive widths, refresh icons, overwrite cancel and confirm. Mock transport; no Windows operations.')
