"""Browser layout checks with the real File Manager HTML and styles; synthetic file rows."""
from pathlib import Path
import os,re
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1];s=root/'src'
html=(s/'files.html').read_text();html=re.sub(r'<script\b[^>]*>.*?</script>','',html,flags=re.S);html=re.sub(r'<link\b[^>]*>','',html);html=re.sub(r'\{\{[^}]*\}\}','',html)
css=''.join((s/f).read_text() for f in ('app.css','users.css','theme.css','navigation.css','files.css'))
assert '/assets/files-v103.css' in (s/'files.html').read_text() and '/assets/files-v103.css' in (s/'Web.cs').read_text()
assert not (s/'LicenseTrust.cs').exists()
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage'])
    page=browser.new_page();page.set_content(html);page.add_style_tag(content=css)
    page.evaluate('''()=>{for(const id of ['local-rows','files-rows']){for(let i=0;i<36;i++){const row=document.createElement('div');row.className='fm-row';row.textContent='Synthetic test entry '+i;document.getElementById(id).append(row)}} document.querySelector('#files-status').textContent='Folder read successfully.';document.querySelector('#files-transport').textContent='DEVELOPMENT ONLY — Local HTTP is enabled. Traffic is not encrypted. Do not expose this listener through a proxy.';document.querySelector('#files-log').textContent='Synthetic transfer activity';}''')
    assert page.locator('.fm-compact-toolbar').count()==0
    for theme in ['light','dark']:
        page.evaluate('(t)=>document.documentElement.dataset.theme=t',theme)
        for w,h in [(1920,1080),(1366,768),(1197,650),(768,900),(390,844)]:
            page.set_viewport_size(dict(width=w,height=h))
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+2'),(theme,w)
            before=page.locator('#files-rows').bounding_box();assert before['height']>90,(theme,w,before)
            for name in ['fm-access-details','fm-history']:
                summary=page.locator('.'+name+' summary');summary.click()
                pop=page.locator('.'+name+' .fm-dock-popover').bounding_box();assert pop['x']>=-1 and pop['x']+pop['width']<=w+1,(theme,w,pop)
                assert abs(page.locator('#files-rows').bounding_box()['height']-before['height'])<=1,(theme,w,name)
                summary.click()
            assert page.locator('#files-transport').is_visible()
    browser.close()
print('PASS: no top toolbar, five viewport sizes, light/dark, no horizontal overflow, access and activity disclosures preserve list height, development warning retained.')
