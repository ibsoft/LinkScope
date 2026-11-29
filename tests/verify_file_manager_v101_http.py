"""Real browser HTTP upload progress, Firefox-compatible folder input and remote move UI.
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
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def respond(self,value,typ='application/json',status=200):
  b=value.encode() if isinstance(value,str) else value;self.send_response(status);self.send_header('Content-Type',typ);self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
 def do_GET(self):
  if self.path=='/ui/session':self.respond(json.dumps(dict(admin=True,mfaEnabled=True,csrf='test',developmentRemoteHttp=True)))
  elif self.path=='/':self.respond('<!doctype html><meta charset=utf-8><style>'+css+'</style>'+html+'<script>window.showDirectoryPicker=undefined;</script><script>'+js+'</script>','text/html')
  else:self.respond('{}',status=404)
 def do_POST(self):
  assert self.headers['X-CSRF-Token']=='test' and len(self.headers['X-Request-Nonce'])==32
  b=json.loads(self.rfile.read(int(self.headers['Content-Length'])));calls.append(b);a=b['action'];p=b['path']
  if a=='drives':v=dict(ok=True,roots=[dict(path='C:\\',label='C:',displayPath='C:\\',writable=False),dict(path='transfer:',label='Transfer workspace',displayPath='C:\\ProgramData\\LinkScopeFileTransfers',writable=True)],uploadLimit=8388608,downloadLimit=8388608)
  elif a=='list':v=dict(ok=True,entries=[dict(name='Alpha',directory=True),dict(name='Beta',directory=True),dict(name='hello.txt',directory=False,size=5)],writable=p.startswith('transfer:'),displayPath=p.replace('transfer:','C:\\ProgramData\\LinkScopeFileTransfers'))
  elif a=='upload':
   time.sleep(1.0);v=dict(ok=True)
  else:v=dict(ok=True)
  self.respond(json.dumps(v))
server=ThreadingHTTPServer(('127.0.0.1',0),Handler);Thread(target=server.serve_forever,daemon=True).start()
try:
 with tempfile.TemporaryDirectory() as td,sync_playwright() as pw:
  root=Path(td)/'Documents';(root/'Reports').mkdir(parents=True);(root/'Reports'/'test.txt').write_bytes(b'x'*438886)
  browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu']);page=browser.new_page(viewport={'width':1366,'height':768});page.goto('http://127.0.0.1:'+str(server.server_port));page.wait_for_function("document.querySelector('#files-status').textContent==='Folder read successfully.'")
  assert page.locator('#files-path').inner_text()=='C:\\'
  page.click('#local-select');assert page.locator('#fm-picker').is_visible();assert 'read-only' in page.locator('#fm-picker-message').inner_text();page.click('#fm-picker-cancel')
  page.locator('#local-folder-input').set_input_files(str(root));assert page.locator('#local-path').inner_text()=='Documents';page.get_by_role('button',name='Reports',exact=True).click();assert page.locator('#local-path').inner_text()=='Documents/Reports';page.get_by_role('checkbox',name='Select test.txt').check()
  page.click('#files-writable');page.wait_for_function("document.querySelector('#files-mode').textContent==='Read / write' && !document.querySelector('#files-upload').disabled");assert page.locator('#files-path').inner_text()=='C:\\ProgramData\\LinkScopeFileTransfers'
  page.click('#files-upload');page.wait_for_function("document.querySelector('#fm-progress-label').textContent.includes('awaiting scan and save')");assert not page.locator('#fm-progress-bar').get_attribute('value');page.wait_for_function("document.querySelector('#files-status').textContent==='Upload complete.'");assert page.locator('#fm-progress-label').inner_text()=='Saved and verified: test.txt';assert len(base64.b64decode(next(x for x in calls if x['action']=='upload')['data']))==438886
  page.locator('#files-rows .fm-row').filter(has_text='Alpha').drag_to(page.locator('#files-rows .fm-row').filter(has_text='Beta'));page.wait_for_function("document.querySelector('#fm-dialog').open");assert 'Move' in page.locator('#fm-dialog-title').inner_text();page.locator('#fm-dialog-ok').click();page.wait_for_function("document.querySelector('#files-status').textContent==='Move complete.'");assert any(x['action']=='move' and x['path']=='transfer:\\Alpha' and x['target']=='transfer:\\Beta' for x in calls)
  for w,h in [(1920,1080),(1366,768),(1197,650),(768,900),(390,844)]:
   page.set_viewport_size(dict(width=w,height=h));assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+2'),w
  browser.close()
finally:server.shutdown()
assert 'displayPath=current' in (r/'remote/FileExchange.cs').read_text()
assert not (s/'LicenseTrust.cs').exists()
subprocess.run(['node','--check',str(s/'files.js')],check=True)
print('PASS: actual browser HTTP upload, waiting state, confirmed response, path navigation, simulated Firefox folder fallback, remote folder move UI, responsive widths. Mock server; no Windows operations.')
