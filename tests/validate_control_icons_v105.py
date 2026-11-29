"""Browser navigation tests with simulated license responses, not a native authorization test."""
from pathlib import Path
import os,re,json,xml.etree.ElementTree as ET
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1];src=root/'src'
web=(src/'Web.cs').read_text();lic=(src/'ProductActivation.cs').read_text()
assert 'if(session==null||!session.IsAdmin)return "";' in web
assert 'ProductActivation.VerifiedFeatures()' in web and 'Validate(ReadToken(),Machine()).Features&3' in lic
assert 'if(!ProductActivation.Allows(r.Path=="/files"?2:1))' in web
assert '"/remote-control"' not in web.split('ViewerReads=',1)[1].split(';',1)[0]
assert '"/files"' not in web.split('ViewerReads=',1)[1].split(';',1)[0]
for p in src.glob('*.html'):
    t=p.read_text()
    if 'id="ls-main-nav"' in t: assert t.count('{{control-menu}}')==1,p
assert 'Attended · View only' in (src/'remote-control.html').read_text()
assert any(n.get('Include')=='src\\remote-control.html' for n in ET.parse(root/'LinkScope.csproj').iter())
# Decode the exact static C# SVG string literals, rather than duplicate their paths.
method=web.split('static string ControlLink(',1)[1].split('static long? Cursor',1)[0]
icons=[json.loads(m) for m in re.findall(r'"<svg(?:\\.|[^"\\])*?</svg>"',method)]
assert len(icons)==2 and icons[0]!=icons[1]
menu='<details id="ls-control-menu" hidden><summary>Control ▾</summary><div class="ls-control-items">'+''.join('<a data-control-path="'+path+'" aria-disabled="true">'+icon+'<span class="ls-control-label">'+label+'</span><small>Not licensed</small></a>' for path,label,icon in zip(('/remote-control','/files'),('Remote Control','File Manager'),icons))+'</div></details>'

html=(src/'dashboard.html').read_text();header=re.search(r'<header class="ls-header">.*?</header>',html,re.S).group();header=header.replace('{{control-menu}}',menu).replace('{{brand}}','LinkScope').replace('{{admin-hidden}}','').replace('{{unread-hidden}}','hidden')
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
    for width in (390,1366,1920):
        page=browser.new_page(viewport={'width':width,'height':900})
        page.set_content('<html><head></head><body>'+header+'</body></html>')
        for f in ('theme.css','navigation.css'):page.add_style_tag(content=(src/f).read_text())
        page.evaluate('''()=>{window.license={state:'inactive'};window.fetch=async()=>new Response(JSON.stringify(window.license));}''')
        page.add_script_tag(content=(src/'theme.js').read_text());page.evaluate("document.dispatchEvent(new Event('DOMContentLoaded'))")
        assert page.locator('#ls-control-menu').is_hidden()
        page.evaluate("window.license={state:'valid',fileManager:true,remoteDesktop:false};document.dispatchEvent(new Event('linkscope:license-changed'))")
        page.wait_for_function("!document.getElementById('ls-control-menu').hidden")
        if page.locator('#ls-menu-toggle').is_visible():page.locator('#ls-menu-toggle').click()
        page.locator('#ls-control-menu summary').click()
        page.wait_for_function("document.getElementById('ls-control-menu').open")
        assert page.locator('[data-control-path="/files"]').get_attribute('href')=='/files'
        assert page.locator('[data-control-path="/remote-control"]').get_attribute('aria-disabled')=='true'
        for theme in ('light','dark'):
            page.evaluate('(theme)=>document.documentElement.dataset.theme=theme',theme)
            for path in ('/remote-control','/files'):
                link=page.locator('[data-control-path="'+path+'"]')
                icon=link.locator('svg');label=link.locator('.ls-control-label')
                assert icon.is_visible() and icon.get_attribute('aria-hidden')=='true'
                ib=icon.bounding_box();lb=label.bounding_box()
                assert ib['width']==16 and ib['height']==16 and ib['x']+ib['width']<=lb['x'],(width,theme,ib,lb)
                assert icon.evaluate('(el)=>getComputedStyle(el).color')==link.evaluate('(el)=>getComputedStyle(el).color')
        b=page.locator('.ls-control-items').bounding_box();assert b and b['x']>=0 and b['x']+b['width']<=width+1,(width,b)
        page.evaluate("window.license={state:'valid',fileManager:true,remoteDesktop:true};document.dispatchEvent(new Event('linkscope:license-changed'))")
        page.wait_for_function("document.querySelector('[data-control-path=\"/remote-control\"]').getAttribute('href')==='/remote-control'")
        page.evaluate("window.license={state:'invalid'};document.dispatchEvent(new Event('linkscope:license-changed'))")
        page.wait_for_function("document.getElementById('ls-control-menu').hidden")
        assert page.locator('[data-control-path="/files"]').get_attribute('href') is None
        page.close()
    browser.close()
print('PASS: V105 icon layout in light/dark themes, navigation visibility, single-feature licenses, both features, invalidation and dropdown bounds at 390/1366/1920 px (simulated license responses).')
