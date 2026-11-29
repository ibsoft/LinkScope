"""V108 settings and real Chromium viewer with simulated server and storage."""
from pathlib import Path
import os,re
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]; src=root/'src'
html=(src/'remote-viewer.html').read_text(); main=(src/'remote-control.html').read_text(); web=(src/'Web.cs').read_text(); broker=(src/'DesktopViewer.cs').read_text()
assert main.split('<main',1)[1]==html.split('<main',1)[1]
assert 'Asset("/assets/desktop-v108.js","desktop.js","application/javascript")' in web
assert 'Asset("/assets/desktop-v108.css","desktop.css","text/css")' in web
assert 'v.width>=480&&v.width<=1920&&v.quality>=30&&v.quality<=85' in broker
assert 'computer=Environment.MachineName,windows=Environment.OSVersion.VersionString' in broker
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
    p=browser.new_page(viewport={'width':1000,'height':750}); errors=[];p.on('pageerror',lambda e: errors.append(str(e)))
    p.set_content(re.sub(r'<script[^>]*>.*?</script>|<link[^>]*>','',html,flags=re.S))
    for f in ('theme.css','app.css','desktop.css'):p.add_style_tag(content=(src/f).read_text())
    p.evaluate('''()=>{window.calls=[];window.saved={};Object.defineProperty(window,'localStorage',{value:{getItem:k=>window.saved[k]||null,setItem:(k,v)=>window.saved[k]=v}});window.fetch=async(path,opt)=>{if(path==='/ui/session')return new Response(JSON.stringify({admin:true,mfaEnabled:true,developmentRemoteHttp:true,csrf:'test'}));const r=JSON.parse(opt.body);window.calls.push(r);if(r.action==='connect')return new Response(JSON.stringify({lease:'c'.repeat(32),computer:'TEST-SERVER',windows:'Windows test version'}));if(r.action==='disconnect')return new Response('{}');let c=document.createElement('canvas');c.width=640;c.height=480;c.getContext('2d').fillRect(0,0,640,480);const blob=await new Promise(r=>c.toBlob(r,'image/jpeg'));return new Response(blob,{headers:{'Content-Type':'image/jpeg'}})}}''')
    p.add_script_tag(content=(src/'desktop.js').read_text());p.wait_for_function("!document.getElementById('rd-pair').disabled")
    p.locator('#rd-options').click();p.locator('#rd-profile').select_option('480,30');assert p.locator('#rd-width').input_value()=='480' and p.locator('#rd-target').input_value()=='1' and p.locator('#rd-quality').is_disabled()
    p.locator('#rd-profile').select_option('custom');p.locator('#rd-width').select_option('960');p.locator('#rd-quality').evaluate("el=>{el.value='73';el.dispatchEvent(new Event('input'))}")
    assert p.locator('#rd-quality-value').inner_text()=='73'
    p.locator('#rd-scale').select_option('zoom');p.locator('#rd-zoom').evaluate("el=>{el.value='200';el.dispatchEvent(new Event('input'))}");p.locator('#rd-scroll').check();p.locator('#rd-cursor').select_option('dot');p.locator('#rd-warn-full').check();p.locator('#rd-save').click()
    stored=p.evaluate('JSON.parse(Object.values(window.saved)[0])');assert stored['rd-quality']=='73' and stored['rd-zoom']=='200' and len(stored)==11
    assert 'lease' not in stored and 'invitation' not in stored and 'csrf' not in stored
    p.locator('#rd-reset').click();assert p.locator('#rd-profile').input_value()=='1280,60';p.locator('#rd-load').click();assert p.locator('#rd-profile').input_value()=='custom' and p.locator('#rd-cursor').input_value()=='dot' and p.locator('#rd-quality').input_value()=='73'
    # Invalid persisted values are rejected, not forwarded as requests.
    p.evaluate("window.saved[Object.keys(window.saved)[0]]=JSON.stringify({'rd-profile':'custom','rd-width':'999999','rd-quality':'-1','rd-zoom':'abc','rd-scroll':'true'})")
    p.locator('#rd-load').click();assert p.locator('#rd-width').input_value()=='1280' and p.locator('#rd-quality').input_value()=='60' and not p.locator('#rd-scroll').is_checked()
    p.evaluate('(v)=>window.saved[Object.keys(window.saved)[0]]=JSON.stringify(v)',stored);p.locator('#rd-load').click()
    for width in (390,768,1920,1000):
        p.set_viewport_size({'width':width,'height':750});assert p.locator('#rd-settings').evaluate('el=>el.scrollWidth<=el.clientWidth+2'),width
    p.locator('[data-close=rd-settings]').click();p.locator('#rd-pair').click();p.locator('#rd-invite').fill('a'*32+'.'+'b'*64);p.locator('#rd-submit').click();p.wait_for_function("!document.getElementById('rd-canvas').hidden")
    p.wait_for_function("window.calls.some(x=>x.action==='frame'&&x.width===960&&x.quality===73)")
    assert p.locator('#rd-canvas').evaluate('el=>el.style.width')=='1280px'
    p.mouse.move(450,400);assert not p.locator('#rd-cursor-dot').evaluate('el=>el.hidden')
    p.mouse.move(980,400);p.wait_for_function("document.getElementById('rd-stage').scrollLeft>0")
    p.mouse.move(500,2);p.locator('#rd-options').click();assert p.locator('#rd-info-machine').inner_text()=='TEST-SERVER' and p.locator('#rd-info-os').inner_text()=='Windows test version'
    assert p.locator('#rd-info-size').inner_text()=='640 × 480' and p.locator('#rd-info-total').inner_text()!='—';assert p.locator('#rd-perm-view').inner_text()=='Active · view only'
    p.locator('[data-close=rd-settings]').click();p.locator('#rd-full').click();assert p.locator('#rd-full-warning').is_visible();p.locator('[data-close=rd-full-warning]').click();assert not p.evaluate('!!document.fullscreenElement')
    p.locator('#rd-full').click();p.locator('#rd-full-confirm').click();p.wait_for_function("document.fullscreenElement && document.fullscreenElement.id==='rd-stage'");p.evaluate('document.exitFullscreen()');p.wait_for_function('!document.fullscreenElement')
    p.mouse.move(500,2);p.locator('#rd-stop').click();assert p.locator('#rd-info-machine').inner_text()=='—' and p.locator('#rd-cursor-dot').is_hidden();assert not errors,errors
    browser.close()
print('PASS: V108 profiles, custom request bounds, zoom, auto-scroll, local cursor, preference save/load and malformed preferences, live metrics, fullscreen warning/confirmation and responsive modal (mock server/storage).')
