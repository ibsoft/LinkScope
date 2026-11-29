"""Browser navigation tests with simulated license responses, not a native authorization test."""
from pathlib import Path
import os,re,xml.etree.ElementTree as ET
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
assert any(n.get('Include')=='src\\remote-control.html' for n in ET.parse(root/'LinkScope.csproj').iter())
menu='''<details id="ls-control-menu" hidden><summary>Control ▾</summary><div class="ls-control-items"><a data-control-path="/remote-control" aria-disabled="true">Remote Control<small>Not licensed</small></a><a data-control-path="/files" aria-disabled="true">File Manager<small>Not licensed</small></a></div></details>'''
html=(src/'dashboard.html').read_text();header=re.search(r'<header class="ls-header">.*?</header>',html,re.S).group();header=header.replace('{{control-menu}}',menu).replace('{{brand}}','LinkScope').replace('{{admin-hidden}}','').replace('{{unread-hidden}}','hidden')
account=(src/'account.html').read_text()
license_section=re.search(r'<section class="account-license-card" \{\{admin-hidden\}\}>.*?</section>',account,re.S).group().replace('{{admin-hidden}}','').replace('{{license-heading}}','Product Activation').replace('{{license-action}}','Open activation').replace('{{license-status}}','Checking license status…').replace('{{license-badge}}','unknown')
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
    for width in (390,1366,1920):
        page=browser.new_page(viewport={'width':width,'height':900})
        page.set_content('<html><head><base href="https://linkscope.test/"></head><body data-page="account">'+header+'<main>'+license_section+'</main><footer class="ls-version-footer"><span>Copyright</span><span id="ls-footer-license" class="ls-footer-license" role="status" hidden>Licensed</span><span class="ls-version-value">Version test</span></footer></body></html>')
        for f in ('app.css','users.css','theme.css','navigation.css'):page.add_style_tag(content=(src/f).read_text())
        page.evaluate('''()=>{window.license={state:'inactive'};window.fetch=async()=>new Response(JSON.stringify(window.license));}''')
        page.add_script_tag(content=(src/'theme.js').read_text());page.evaluate("document.dispatchEvent(new Event('DOMContentLoaded'))")
        page.wait_for_function("document.getElementById('account-license-status').textContent==='Not licensed'")
        assert page.locator('#ls-footer-license').is_hidden()
        assert page.locator('#ls-control-menu').is_hidden();assert page.locator('#account-license-action').inner_text()=='Open activation'
        assert page.locator('#account-license-action').evaluate("e=>e.tagName")== 'BUTTON'
        page.evaluate("window.license={state:'valid',fileManager:true,remoteDesktop:false};document.dispatchEvent(new Event('linkscope:license-changed'))")
        page.wait_for_function("!document.getElementById('ls-control-menu').hidden");assert page.locator('#account-license-action').inner_text()=='Manage license'
        assert page.locator('#account-license-status').inner_text()=='Licensed'
        assert page.locator('#ls-footer-license').is_visible()
        assert page.locator('#account-license-status').evaluate("e=>e.classList.contains('ok')")
        assert page.locator('#account-license-heading').inner_text()=='Product license'
        for theme in ('light','dark'):
            page.evaluate("theme=>document.documentElement.dataset.theme=theme",theme)
            card=page.locator('.account-license-card').bounding_box();button=page.locator('#account-license-action').bounding_box()
            assert card and button and button['x']>=card['x'] and button['x']+button['width']<=card['x']+card['width']
            assert button['height']>=42
            badge=page.locator('#ls-footer-license').bounding_box()
            assert badge and badge['x']>=0 and badge['x']+badge['width']<=width
        if page.locator('#ls-menu-toggle').is_visible():page.locator('#ls-menu-toggle').click()
        page.locator('#ls-control-menu summary').click()
        page.wait_for_function("document.getElementById('ls-control-menu').open")
        assert page.locator('[data-control-path="/files"]').get_attribute('href')=='/files'
        assert page.locator('[data-control-path="/remote-control"]').get_attribute('aria-disabled')=='true'
        b=page.locator('.ls-control-items').bounding_box();assert b and b['x']>=0 and b['x']+b['width']<=width+1,(width,b)
        page.evaluate("window.license={state:'valid',fileManager:true,remoteDesktop:true};document.dispatchEvent(new Event('linkscope:license-changed'))")
        page.wait_for_function("document.querySelector('[data-control-path=\"/remote-control\"]').getAttribute('href')==='/remote-control'")
        page.evaluate("window.license={state:'invalid'};document.dispatchEvent(new Event('linkscope:license-changed'))")
        page.wait_for_function("document.getElementById('account-license-status').textContent==='Invalid or expired license'")
        assert page.locator('[data-control-path="/files"]').get_attribute('href') is None;assert page.locator('#account-license-action').inner_text()=='Open activation'
        assert page.locator('#account-license-status').evaluate("e=>e.classList.contains('review')")
        assert page.locator('#ls-footer-license').is_hidden()
        page.evaluate("window.fetch=async()=>{throw Error('offline')};document.dispatchEvent(new Event('linkscope:license-changed'))")
        page.wait_for_function("document.getElementById('account-license-status').textContent==='License status unavailable'")
        assert page.locator('#account-license-action').inner_text()=='Manage license'
        assert page.locator('#ls-footer-license').is_hidden()
        page.evaluate("""()=>{
            window.raceCount=0;
            window.fetch=()=>{
                window.raceCount++;
                if(window.raceCount===1)return new Promise(resolve=>window.finishOldLicense=()=>resolve(new Response(JSON.stringify({state:'inactive'}))));
                return Promise.resolve(new Response(JSON.stringify({state:'valid',fileManager:true})));
            };
            document.dispatchEvent(new Event('linkscope:license-changed'));
            document.dispatchEvent(new Event('linkscope:license-changed'));
            window.finishOldLicense();
        }""")
        page.wait_for_function("document.getElementById('account-license-status').textContent==='Licensed'")
        assert page.evaluate('window.raceCount')==2
        assert page.locator('#ls-footer-license').is_visible()
        if page.locator('#ls-menu-toggle').get_attribute('aria-expanded')=='true':page.locator('#ls-menu-toggle').click()
        page.route('https://linkscope.test/activation*',lambda route:route.fulfill(status=200,body='License management'))
        with page.expect_navigation(url=re.compile(r'https://linkscope\.test/activation')):
            page.locator('#account-license-action').click()
        assert page.locator('body').inner_text()=='License management'
        page.close()
    page=browser.new_page(viewport={'width':1366,'height':900})
    activation=(src/'activation.html').read_text().split('<main>',1)[1].split('</main>',1)[0]
    page.set_content('<html><body data-page="activation"><main>'+activation+'</main></body></html>')
    for f in ('app.css','users.css','theme.css','files.css'):page.add_style_tag(content=(src/f).read_text())
    page.evaluate("""()=>{
        window.license={state:'inactive',trustConfigured:true,machineId:'a'.repeat(64)};
        window.fetch=async(path,opt)=>{if(path==='/ui/activation'&&window.failStatus)throw Error('Status unavailable');return new Response(JSON.stringify(path==='/ui/session'?{admin:true,mfaEnabled:true,csrf:'test'}:window.license));};
    }""")
    page.add_script_tag(content=(src/'activation.js').read_text().replace("location.protocol==='https:'",'true'))
    page.wait_for_function("!document.getElementById('activation-submit').disabled")
    assert page.locator('#activation-submit').inner_text()=='Activate license'
    assert page.locator('#activation-state').evaluate("e=>e.classList.contains('review')")
    assert page.locator('#activation-otp').is_visible()
    for width in (360,800,1366):
        page.set_viewport_size({'width':width,'height':900})
        for theme in ('light','dark'):
            page.evaluate("theme=>document.documentElement.dataset.theme=theme",theme)
            assert page.evaluate('document.documentElement.scrollWidth')<=width
            for selector in ('.license-status-card','.license-machine-card','.license-entitlements-card','.license-form-card','#activation-machine','#activation-token','#activation-submit'):
                box=page.locator(selector).bounding_box()
                assert box and box['x']>=0 and box['x']+box['width']<=width+1,(width,theme,selector,box)
    page.evaluate("window.license={state:'valid',trustConfigured:true,machineId:'a'.repeat(64),fileManager:true,maxConcurrentSessions:2}")
    page.fill('#activation-token','synthetic-token');page.fill('#activation-password','synthetic-password');page.fill('#activation-otp','123456')
    page.locator('#activation-submit').click()
    page.wait_for_function("document.getElementById('activation-state').textContent==='Verified license'")
    assert page.locator('#activation-state').evaluate("e=>e.classList.contains('ok')")
    assert page.locator('#activation-form-heading').inner_text()=='Renew license'
    assert page.locator('#activation-submit').inner_text()=='Renew license'
    assert page.locator('#activation-password').input_value()=='' and page.locator('#activation-otp').input_value()==''
    page.evaluate("window.failStatus=true")
    page.locator('#activation-refresh').click()
    page.wait_for_function("document.getElementById('activation-state').textContent==='Unable to verify license'")
    assert page.locator('#activation-state').evaluate("e=>e.classList.contains('unknown')")
    assert page.locator('#activation-submit').is_disabled()
    assert 'Status unavailable' in page.locator('#activation-feedback').inner_text()
    page.evaluate("window.failStatus=false;window.license={state:'invalid',trustConfigured:true,machineId:'a'.repeat(64)}")
    page.locator('#activation-refresh').click()
    page.wait_for_function("document.getElementById('activation-state').textContent==='Invalid or expired license'")
    assert page.locator('#activation-state').evaluate("e=>e.classList.contains('fail')")
    assert page.locator('#activation-submit').inner_text()=='Activate license'
    page.close()
    browser.close()
assert 'href="/activation"' not in (src/'files.html').read_text()
assert 'href="/activation"' not in (src/'remote-control.html').read_text()
assert 'licensed?"Manage license":"Open activation"' in web
print('PASS: license card and footer, management button, activation/renewal, failure handling and Control navigation at 390/1366/1920 px (simulated license responses).')
