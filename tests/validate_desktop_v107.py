"""Detached viewer, centered auto-hide toolbar and fullscreen scope (mock server)."""
from pathlib import Path
import os,re,xml.etree.ElementTree as ET
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]; src=root/'src'
web=(src/'Web.cs').read_text(); main=(src/'remote-control.html').read_text(); clean=(src/'remote-viewer.html').read_text()
assert 'Asset("/remote-viewer","remote-viewer.html","text/html")' in web
assert '"/ui/desktop","/remote-control","/remote-viewer","/files"' in web
assert 'r.Path=="/files"||r.Path=="/remote-control"||r.Path=="/remote-viewer"' in web
assert 'ProductActivation.Allows(r.Path=="/files"?2:1)' in web
assert 'src\\remote-viewer.html' in (root/'LinkScope.csproj').read_text()
assert '/resource:src\\remote-viewer.html,remote-viewer.html' in (root/'Build.cmd').read_text()
ET.parse(root/'LinkScope.csproj')
assert '<header' not in clean and '<nav' not in clean and 'theme-v95.js' not in clean
assert 'href="/remote-viewer" id="rd-detach" target="_blank" rel="noopener noreferrer"' in main
assert main.split('<main',1)[1]==clean.split('<main',1)[1]
# Run the actual markup, CSS, JS with fake session and JPEG responses.
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
    p=browser.new_page(viewport={'width':1366,'height':768})
    p.set_content(re.sub(r'<script[^>]*>.*?</script>|<link[^>]*>','',clean,flags=re.S))
    for f in ('theme.css','app.css','desktop.css'):p.add_style_tag(content=(src/f).read_text())
    p.evaluate('''()=>{window.calls=[];window.fetch=async(path,opt)=>{if(path==='/ui/session')return new Response(JSON.stringify({admin:true,mfaEnabled:true,developmentRemoteHttp:true,csrf:'test'}));const r=JSON.parse(opt.body);window.calls.push(r.action);if(r.action==='connect')return new Response(JSON.stringify({lease:'c'.repeat(32)}));if(r.action==='disconnect')return new Response('{}');let c=document.createElement('canvas');c.width=640;c.height=360;const ctx=c.getContext('2d');ctx.fillStyle='#336699';ctx.fillRect(0,0,640,360);const blob=await new Promise(r=>c.toBlob(r,'image/jpeg'));return new Response(blob,{headers:{'Content-Type':'image/jpeg'}})}}''')
    p.add_script_tag(content=(src/'desktop.js').read_text())
    p.wait_for_function("!document.getElementById('rd-pair').disabled")
    assert p.locator('#rd-full').is_disabled()
    assert p.locator('header,nav,#ls-theme-switch').count()==0
    assert p.locator('#rd-detach').is_hidden()
    p.locator('#rd-pair').click();p.locator('#rd-invite').fill('a'*32+'.'+'b'*64);p.locator('#rd-submit').click();p.wait_for_function("!document.getElementById('rd-canvas').hidden")
    # Verify overlay doesn't resize stage, and hover reveals at top center.
    p.mouse.move(600,400)
    p.wait_for_function("document.getElementById('rd-toolbar-shell').classList.contains('rd-collapsed')")
    rect=p.locator('#rd-stage').bounding_box();assert rect['height']>=766,rect
    p.mouse.move(683,2);p.wait_for_function("!document.getElementById('rd-toolbar-shell').classList.contains('rd-collapsed')")
    box=p.locator('#rd-bar').bounding_box();assert abs(box['x']+box['width']/2-683)<2,box
    assert p.locator('#rd-stage').bounding_box()==rect
    p.locator('#rd-hide').click();assert p.locator('#rd-bar').is_hidden()
    p.mouse.move(600,400);p.mouse.move(683,2);p.wait_for_function("!document.getElementById('rd-toolbar-shell').classList.contains('rd-collapsed')")
    # Pinning overrides auto-hide; display controls are local only.
    p.locator('#rd-pin').click();p.mouse.move(600,400);p.wait_for_timeout(850)
    assert p.locator('#rd-bar').is_visible() and p.locator('#rd-pin').get_attribute('aria-pressed')=='true'
    p.locator('#rd-options').click();p.locator('#rd-scale').select_option('stretch');p.locator('#rd-render').select_option('sharp');p.locator('#rd-stats').uncheck()
    assert p.locator('#rd-stage').evaluate("el=>el.classList.contains('rd-stretch') && el.classList.contains('rd-sharp')")
    assert p.locator('#rd-status>div').is_hidden()
    p.locator('#rd-reset').click();assert p.locator('#rd-scale').input_value()=='fit' and p.locator('#rd-stats').is_checked()
    assert not p.locator('#rd-stage').evaluate("el=>el.classList.contains('rd-stretch') || el.classList.contains('rd-sharp')")
    p.locator('[data-close=rd-settings]').click();p.locator('#rd-pin').click();p.mouse.move(600,400)
    p.wait_for_function("document.getElementById('rd-toolbar-shell').classList.contains('rd-collapsed')")
    p.mouse.move(683,2);p.wait_for_function("!document.getElementById('rd-toolbar-shell').classList.contains('rd-collapsed')")
    # Actual Fullscreen API where available in headless Chromium.
    p.locator('#rd-full').click();p.wait_for_function("document.fullscreenElement && document.fullscreenElement.id==='rd-stage'")
    assert p.evaluate("!document.fullscreenElement.contains(document.getElementById('rd-bar'))")
    assert p.evaluate("!document.fullscreenElement.contains(document.getElementById('rd-status'))")
    p.evaluate('document.exitFullscreen()');p.wait_for_function('!document.fullscreenElement')
    p.mouse.move(683,2);p.wait_for_function("!document.getElementById('rd-toolbar-shell').classList.contains('rd-collapsed')")
    p.locator('#rd-stop').click();p.wait_for_function("window.calls.includes('disconnect')")
    assert p.locator('#rd-canvas').is_hidden() and p.locator('#rd-bar').is_visible()
    for width in (390,768,1920):
        p.set_viewport_size({'width':width,'height':900});assert p.evaluate('document.documentElement.scrollWidth <= innerWidth+1'),width
    browser.close()
print('PASS: standalone route/build wiring, no navigation, toolbar centering, automatic hide/reveal, explicit hide, constant desktop height, stage-only actual fullscreen, disconnect and responsive widths (mock server).')
