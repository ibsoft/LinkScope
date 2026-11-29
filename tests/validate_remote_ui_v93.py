"""Browser layout and empty-folder guidance checks; no native service execution."""
from pathlib import Path
import os
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]; src=root/'src'
activation=(src/'activation.html').read_text().split('<main>',1)[1].split('</main>',1)[0]
files=(src/'files.html').read_text().split('<main class="files-workspace">',1)[1].split('</main>',1)[0]
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
    for width in (390,1366):
        page=browser.new_page(viewport={'width':width,'height':1000})
        page.set_content('<body data-page="activation"><main>'+activation+'</main></body>')
        for name in ('app.css','users.css','theme.css','navigation.css','files.css'):
            page.add_style_tag(content=(src/name).read_text())
        for mfa in (False,True):
            page.locator('#activation-mfa').evaluate('(el,show)=>el.hidden=!show',mfa)
            field=page.locator('#activation-otp' if mfa else '#activation-password').bounding_box()
            button=page.locator('#activation-submit').bounding_box()
            assert button['y']-(field['y']+field['height'])>=17,(width,mfa,field,button)
        page.close()
    page=browser.new_page();page.set_content('<main class="files-workspace">'+files+'</main>')
    page.evaluate('''()=>{window.fetch=async(path,opt)=>new Response(JSON.stringify(path==='/ui/session'?{admin:true,mfaEnabled:true,developmentRemoteHttp:true,csrf:'test'}:JSON.parse(opt.body).action==='drives'?{roots:[{path:'',label:'Exchange',writable:false}],driveBrowsing:false}:{entries:[],truncated:false}));}''')
    page.add_script_tag(content=(src/'files.js').read_text().replace('location.protocol',"'http:'"))
    page.wait_for_function("document.getElementById('files-note').textContent.includes('Place a file')")
    assert '%ProgramData%' in page.locator('#files-note').inner_text()
    assert page.locator('#files-status').inner_text()=='Folder read successfully.'
    browser.close()
print('PASS: V93 activation spacing at 390/1366 px, with/without MFA; empty folder guidance with simulated service response.')
