"""Browser checks for desktop fitting, approved control and monitor switching."""
import os
import re
from pathlib import Path
from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parents[1]
src = root / "src"
markup = re.sub(r"<script[^>]*>.*?</script>|<link[^>]*>", "", (src / "remote-viewer.html").read_text(encoding="utf-8"), flags=re.S)
script = (src / "desktop.js").read_text(encoding="utf-8").replace("location.protocol", "'https:'")

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ["CHROMIUM_PATH"], args=["--disable-gpu"])
    settings = (src / "settings.html").read_text(encoding="utf-8")
    category = re.search(r'<details class="settings-category"[^>]*id="desktop-session-settings".*?</details>', settings, re.S).group()
    file_manager = re.search(r'<details class="settings-category"[^>]*id="remote-transfer-settings".*?</details>', settings, re.S).group()
    quick_links = (src / "app.js").read_text(encoding="utf-8").split("function ensureSettingsQuickLinks(", 1)[1].split("function decorateHealthSection(", 1)[0]
    page = browser.new_page()
    page.set_content('<body data-page="settings"><div class="settings-category-toolbar"></div>' + category + file_manager + '</body>')
    page.add_style_tag(content=(src / "app.css").read_text(encoding="utf-8"))
    page.evaluate("window.byId=id=>document.getElementById(id);window.element=(tag,text)=>{const e=document.createElement(tag);if(text)e.textContent=text;return e;}")
    page.add_script_tag(content="function ensureSettingsQuickLinks(" + quick_links)
    page.evaluate("ensureSettingsQuickLinks([document.getElementById('desktop-session-settings'),document.getElementById('remote-transfer-settings')])")
    assert page.locator("#desktop-session-settings summary .settings-category-icon svg").is_visible()
    assert page.locator('#settings-quick-links button[aria-controls="desktop-session-settings"] svg').is_visible()
    assert page.locator("#remote-transfer-settings .settings-category-title").inner_text() == "File manager"
    assert page.locator('#settings-quick-links button[aria-controls="remote-transfer-settings"]').inner_text() == "File manager"
    page.close()
    for html in ("remote-viewer.html", "remote-control.html"):
        page = browser.new_page(viewport={"width": 900, "height": 600})
        page.set_content(re.sub(r"<script[^>]*>.*?</script>|<link[^>]*>", "", (src / html).read_text(encoding="utf-8"), flags=re.S))
        for css in ("theme.css", "app.css", "navigation.css", "desktop.css"):
            page.add_style_tag(content=(src / css).read_text(encoding="utf-8"))
        assert page.evaluate("document.querySelectorAll('#rd-keys').length===1 && document.getElementById('rd-bar').contains(document.getElementById('rd-keys'))")
        assert page.evaluate("document.querySelectorAll('#rd-copy-remote').length===1 && document.getElementById('rd-bar').contains(document.getElementById('rd-copy-remote'))")
        assert page.locator("#rd-copy-remote").is_disabled()
        assert page.locator("#rd-bar").bounding_box()["height"] <= 44
        for width in (900, 360):
            page.set_viewport_size({"width": width, "height": 600})
            geometry = page.evaluate("""()=>{
                const stage=document.getElementById('rd-stage').getBoundingClientRect();
                const header=document.querySelector('body>header');
                return {width:stage.width,top:stage.top,bottom:stage.bottom,header:header?header.getBoundingClientRect().bottom:0};
            }""")
            assert abs(geometry["width"]-width) <= 1, geometry
            assert abs(geometry["top"]-geometry["header"]) <= 1, geometry
            assert abs(geometry["bottom"]-600) <= 1, geometry
        page.locator("#rd-keys").scroll_into_view_if_needed()
        bar = page.locator("#rd-bar").bounding_box()
        keys = page.locator("#rd-keys").bounding_box()
        assert bar["height"] <= 50 and keys["x"] >= bar["x"] and keys["x"] + keys["width"] <= bar["x"] + bar["width"]
        page.close()
    for approved, streaming, viewport in [(True, False, (900, 600)), (False, False, (1280, 720)), (True, True, (900, 600))]:
        page = browser.new_page(viewport={"width": viewport[0], "height": viewport[1]})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.set_content(markup)
        for css in ("theme.css", "app.css", "desktop.css"):
            page.add_style_tag(content=(src / css).read_text(encoding="utf-8"))
        page.evaluate("""({approved,streaming})=>{
            window.calls=[];window.requests=[];window.frameCount=0;window.frameTimes=[];window.frameFailures=0;window.approved=approved;window.remoteText='Remote text';window.clipboardWrites=[];
            const preferences=new Map();Object.defineProperty(window,'localStorage',{configurable:true,value:{getItem:key=>preferences.get(key)||null,setItem:(key,value)=>preferences.set(key,value)}});
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{if(window.denyClipboard)throw Error('Clipboard permission denied');window.clipboardWrites.push(text);},readText:async()=>window.localText||''}});
            window.fetch=async(path,opt)=>{
                if(path==='/ui/session')return window.expired?new Response('{}',{status:401}):new Response(JSON.stringify({admin:true,mfaEnabled:true,csrf:'test'}));
                const r=JSON.parse(opt.body);window.requests.push(r);
                if(r.action==='input-batch')window.calls.push(...r.events.map(event=>({...event,action:'input'})));else window.calls.push(r);
                if(window.expired)return new Response(JSON.stringify({error:'Access denied.'}),{status:403});
                if(r.action==='status')return new Response(JSON.stringify({console:'user-present',managedPolicy:true,unattended:true,agentVerified:true,controlPolicy:approved,monitors:[{index:0,primary:false,width:1600,height:900},{index:1,primary:true,width:1920,height:1080}]}));
                if(r.action==='connect-managed')return new Response(JSON.stringify({lease:'c'.repeat(32),control:approved}));
                if(r.action==='control')return new Response(JSON.stringify({control:r.control}));
                if(r.action==='input'||r.action==='input-batch'){await new Promise(resolve=>setTimeout(resolve,window.inputDelay||20));if(window.failNextInput){window.failNextInput=false;throw new TypeError('Network unavailable');}if(window.failCopy&&r.kind==='clipboard'&&r.inputAction==='copy')return new Response(JSON.stringify({error:'Remote copy unavailable'}),{status:503});if(window.failInput)return new Response(JSON.stringify({error:'Remote input unavailable'}),{status:400});return new Response(JSON.stringify(r.kind==='clipboard'&&(r.inputAction==='get'||r.inputAction==='copy')?{text:window.remoteText}:{}));}
                if(r.action==='profile'||r.action==='disconnect'||r.action==='release-input')return new Response('{}');
                if(r.action==='frame'){
                    window.frameCount++;window.frameTimes.push(performance.now());
                    if(window.failFrames>0){window.failFrames--;window.frameFailures++;throw new TypeError('Network unavailable');}
                    if(window.frameCount===1)return new Response(JSON.stringify({error:'Desktop frame rate limit reached.'}),{status:429});
                    const c=document.createElement('canvas');c.width=1280;c.height=720;c.getContext('2d').fillRect(0,0,c.width,c.height);
                    return new Response(await new Promise(resolve=>c.toBlob(resolve,'image/jpeg')),{headers:{'Content-Type':'image/jpeg'}});
                }
                return new Response('{}');
            };
            if(!streaming)window.WebSocket=undefined;
            else window.WebSocket=class {
                static OPEN=1;
                constructor(){this.readyState=1;window.fakeSocket=this;window.socketMessages=[];setTimeout(()=>this.onopen&&this.onopen(),0);}
                send(message){window.socketMessages.push(JSON.parse(message));}
                close(){this.readyState=3;if(this.onclose)this.onclose();}
            };
            window.frameSequence=0;
            window.emitFrame=async monitor=>{
                const c=document.createElement('canvas');c.width=1280;c.height=720;c.getContext('2d').fillRect(0,0,c.width,c.height);
                const jpeg=await (await new Promise(resolve=>c.toBlob(resolve,'image/jpeg'))).arrayBuffer();
                const data=new Uint8Array(jpeg.byteLength+12),header=new DataView(data.buffer);header.setInt32(0,monitor,true);header.setUint32(4,++window.frameSequence,true);data.set(new Uint8Array(jpeg),12);
                window.fakeSocket.onmessage({data:data.buffer});
            };
        }""", {"approved": approved, "streaming": streaming})
        page.add_script_tag(content=script)
        page.wait_for_function("!document.getElementById('rd-pair').disabled")
        page.locator("#rd-pin").click()
        page.locator("#rd-pair").click()
        page.wait_for_function("!document.getElementById('rd-submit').disabled")
        assert page.locator("#rd-monitor").input_value() == "1"
        page.locator("#rd-submit").click()
        assert page.locator("#rd-profile").input_value() == "auto"
        initial = page.evaluate("window.calls.find(x=>x.action==='connect-managed').width")
        expected = page.evaluate("Math.max(480,Math.min(1920,Math.ceil(Math.min(document.getElementById('rd-stage').clientWidth,document.getElementById('rd-stage').clientHeight*1920/1080)*devicePixelRatio)))")
        assert initial == expected
        if streaming:
            page.wait_for_function("!!(window.fakeSocket&&window.fakeSocket.onmessage)")
            page.evaluate("window.emitFrame(1)")
            page.wait_for_function("!document.getElementById('rd-canvas').hidden")
            page.wait_for_function("window.socketMessages.some(x=>x.action==='ack'&&x.sequence===1)")
            page.evaluate("""async()=>{
                const decode=window.createImageBitmap;
                window.createImageBitmap=async(...args)=>{await new Promise(resolve=>setTimeout(resolve,100));return decode(...args);};
                for(let i=0;i<4;i++)await window.emitFrame(1);
            }""")
            page.wait_for_function("window.socketMessages.some(x=>x.action==='ack'&&x.sequence===5)")
            assert page.evaluate("window.socketMessages.filter(x=>x.action==='ack').length") < 5
            page.wait_for_function("document.getElementById('rd-info-latency').previousElementSibling.textContent==='Decode time'")
            if not page.locator("#rd-options").is_visible():
                page.locator("#rd-reveal").hover()
            page.locator("#rd-options").click()
            page.locator("#rd-monitor").select_option("0")
            page.wait_for_function("window.calls.some(x=>x.action==='profile'&&x.monitor===0)")
            page.locator("#rd-settings-close").click()
            page.wait_for_function("window.calls.some(x=>x.action==='release-input')")
            page.evaluate("window.emitFrame(1)")
            page.wait_for_timeout(150)
            assert "Waiting for selected display" in page.locator("#rd-state").inner_text()
            page.wait_for_function("window.socketMessages.some(x=>x.action==='ack'&&x.sequence===6)")
            bounds = page.locator("#rd-canvas").bounding_box()
            before = page.evaluate("window.calls.filter(x=>x.action==='input').length")
            page.mouse.click(bounds["x"] + bounds["width"]/2, bounds["y"] + bounds["height"]/2)
            page.wait_for_timeout(100)
            assert page.evaluate("window.calls.filter(x=>x.action==='input').length") == before
            page.evaluate("window.emitFrame(0)")
            page.wait_for_function("document.getElementById('rd-state').textContent.startsWith('Sharing')")
            page.mouse.click(bounds["x"] + bounds["width"]/2, bounds["y"] + bounds["height"]/2)
            page.wait_for_function("n=>window.calls.filter(x=>x.action==='input').length>n", arg=before)
            page.locator("#rd-options").click()
            page.set_viewport_size({"width": 1200, "height": 720})
            page.wait_for_function("initial=>window.calls.some(x=>x.action==='profile'&&x.width>initial)", arg=initial)
            page.locator("#rd-profile").select_option("640,40")
            page.wait_for_function("window.calls.some(x=>x.action==='profile'&&x.width===640&&x.quality===40)")
            page.wait_for_timeout(400)
            count = page.evaluate("window.calls.filter(x=>x.action==='profile').length")
            page.set_viewport_size({"width": 1000, "height": 650})
            page.wait_for_timeout(400)
            assert page.evaluate("window.calls.filter(x=>x.action==='profile').length") == count
            page.locator("#rd-settings-close").click()
            page.locator("#rd-full").click()
            page.wait_for_function("document.fullscreenElement && document.fullscreenElement.id==='rd-workspace'")
            assert page.locator("#rd-status").evaluate("e=>getComputedStyle(e).clipPath==='inset(50%)'")
            assert page.locator("#rd-fps").is_hidden()
            page.evaluate("""async()=>{
                for(let i=0;i<6;i++){await window.emitFrame(0);await new Promise(resolve=>setTimeout(resolve,220));}
            }""")
            page.wait_for_function("document.getElementById('rd-fps').textContent!=='— FPS'")
            page.evaluate("window.remoteText='Fullscreen copy'")
            page.locator("#rd-copy-remote").click()
            page.wait_for_function("window.clipboardWrites.includes('Fullscreen copy')")
            assert page.locator("#rd-clipboard-feedback").is_visible()
            assert page.locator("#rd-hide .rd-toolbar-stats").inner_text() == page.locator("#rd-fps").text_content() + " · " + page.locator("#rd-rate").text_content()
            page.locator("#rd-hide").click()
            assert page.locator("#rd-reveal .rd-toolbar-stats").is_visible()
            page.set_viewport_size({"width":360,"height":650})
            assert page.locator("#rd-reveal").evaluate("e=>{const r=e.getBoundingClientRect();return r.left>=0&&r.right<=innerWidth}")
            page.evaluate("document.exitFullscreen()")
            page.wait_for_function("!document.fullscreenElement")
            assert page.locator("#rd-status").is_visible()
            page.evaluate("window.previousSocket=window.fakeSocket;window.fakeSocket.close()")
            page.wait_for_function("!document.getElementById('rd-loading').hidden")
            assert page.locator("#rd-keys").is_disabled()
            page.wait_for_function("window.fakeSocket!==window.previousSocket && document.getElementById('rd-loading').hidden")
            page.evaluate("window.emitFrame(0)")
            page.wait_for_function("window.socketMessages.some(x=>x.action==='ack')")
            assert page.locator("#rd-keys").is_enabled()
            page.evaluate("window.expired=true;window.fakeSocket.close()")
            page.wait_for_function("document.getElementById('rd-help').textContent==='Sign in again'")
            assert "sign-in expired" in page.locator("#rd-state").inner_text()
            assert page.locator("#rd-pair").is_disabled()
        else:
            page.wait_for_function("!document.getElementById('rd-canvas').hidden")
            assert page.evaluate("window.frameCount") >= 2
            page.wait_for_function("window.frameTimes.length>=4")
            times = page.evaluate("window.frameTimes.slice(0,4)")
            assert times[3]-times[2] >= 85, times
            assert page.locator("#rd-control").inner_text() == ("Full control" if approved else "View only")
            canvas = page.locator("#rd-canvas")
            stage = page.locator("#rd-stage")
            bounds = canvas.bounding_box()
            outer = stage.bounding_box()
            assert bounds["x"] >= outer["x"] - 1 and bounds["y"] >= outer["y"] - 1
            assert bounds["x"] + bounds["width"] <= outer["x"] + outer["width"] + 1
            assert bounds["y"] + bounds["height"] <= outer["y"] + outer["height"] + 1
            page.mouse.click(bounds["x"] + bounds["width"] / 2, bounds["y"] + bounds["height"] / 2)
            if approved:
                page.evaluate("window.remoteText='Toolbar copy'")
                page.locator("#rd-copy-remote").click()
                page.wait_for_function("window.clipboardWrites.includes('Toolbar copy')")
                assert page.locator("#rd-clipboard-feedback").is_visible()
                assert "copied to local clipboard" in page.locator("#rd-clipboard-feedback").inner_text()
                page.evaluate("window.denyClipboard=true")
                page.locator("#rd-copy-remote").click()
                page.wait_for_function("document.getElementById('rd-clipboard-feedback').textContent.includes('permission denied')")
                assert not page.locator("#rd-canvas").is_hidden()
                page.evaluate("window.denyClipboard=false;window.remoteText='Remote text'")
                page.wait_for_function("window.calls.some(x=>x.action==='input'&&x.inputAction==='up')")
                inputs = page.evaluate("window.calls.filter(x=>x.action==='input'&&x.kind==='mouse')")
                assert [x["inputAction"] for x in inputs[-4:]] == ["move", "down", "move", "up"]
                assert abs(inputs[-4]["x"] - 32768) < 200 and abs(inputs[-4]["y"] - 32768) < 200
                page.evaluate("""()=>{
                    window.contextMenuPrevented=false;
                    document.addEventListener('contextmenu',event=>{window.contextMenuPrevented=event.defaultPrevented;},{once:true});
                }""")
                page.mouse.click(bounds["x"] + bounds["width"] / 2, bounds["y"] + bounds["height"] / 2, button="right")
                page.wait_for_function("window.calls.some(x=>x.action==='input'&&x.inputAction==='up'&&x.button==='right')")
                assert page.evaluate("window.contextMenuPrevented")
                right = page.evaluate("window.calls.filter(x=>x.action==='input'&&x.button==='right')")
                assert [x["inputAction"] for x in right] == ["down", "up"]
                assert page.evaluate("document.activeElement.id") == "rd-canvas"
                page.keyboard.press("a")
                page.wait_for_function("window.calls.some(x=>x.action==='input'&&x.kind==='key'&&x.inputAction==='up'&&x.key===65)")
                prior_calls = page.evaluate("window.calls.length")
                page.keyboard.press("Shift+Digit1")
                page.keyboard.press("Minus")
                page.keyboard.press("Equal")
                page.keyboard.press("Shift+Minus")
                page.keyboard.press("Shift+Equal")
                page.keyboard.press("Control+Minus")
                page.keyboard.down("Shift")
                page.keyboard.down("Digit1")
                page.keyboard.up("Shift")
                page.keyboard.up("Digit1")
                page.wait_for_function("n=>window.calls.slice(n).filter(x=>x.action==='input'&&x.kind==='key').length>=24", arg=prior_calls)
                keys = page.evaluate("n=>window.calls.slice(n).filter(x=>x.action==='input'&&x.kind==='key').map(x=>[x.inputAction,x.key])", prior_calls)
                assert keys == [["down",16],["down",49],["up",49],["up",16],["down",189],["up",189],["down",187],["up",187],["down",16],["down",189],["up",189],["up",16],["down",16],["down",187],["up",187],["up",16],["down",17],["down",189],["up",189],["up",17],["down",16],["down",49],["up",16],["up",49]], keys
                prior_calls = page.evaluate("window.calls.length")
                page.evaluate("""()=>{
                    const c=document.getElementById('rd-canvas');
                    c.dispatchEvent(new KeyboardEvent('keydown',{key:'Ω',bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keyup',{key:'Ω',bubbles:true,cancelable:true}));
                }""")
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.action==='input'&&x.inputAction==='text')", arg=prior_calls)
                assert page.evaluate("n=>window.calls.slice(n).filter(x=>x.action==='input').map(x=>[x.inputAction,x.text])", prior_calls) == [["text", "Ω"]]
                prior_calls = page.evaluate("window.calls.length")
                page.evaluate("""async()=>{
                    const c=document.getElementById('rd-canvas'),r=c.getBoundingClientRect();
                    for(let i=0;i<8;i++){
                        c.dispatchEvent(new PointerEvent('pointermove',{clientX:r.left+r.width*i/8,clientY:r.top+r.height/2,pointerId:1}));
                        await new Promise(resolve=>setTimeout(resolve,20));
                    }
                }""")
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.action==='input'&&x.inputAction==='move'&&x.x>55000)", arg=prior_calls)
                moves = page.evaluate("n=>window.calls.slice(n).filter(x=>x.action==='input'&&x.inputAction==='move')", prior_calls)
                assert len(moves) >= 3, moves
                prior_calls = page.evaluate("window.calls.length")
                page.evaluate("""()=>{
                    const c=document.getElementById('rd-canvas'),r=c.getBoundingClientRect();
                    c.dispatchEvent(new PointerEvent('pointermove',{clientX:r.left+r.width/4,clientY:r.top+r.height/2,pointerId:1}));
                    c.dispatchEvent(new PointerEvent('pointermove',{clientX:r.left+r.width*3/4,clientY:r.top+r.height/2,pointerId:1}));
                    c.dispatchEvent(new KeyboardEvent('keydown',{key:'a',code:'KeyA',bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keyup',{key:'a',code:'KeyA',bubbles:true,cancelable:true}));
                }""")
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.action==='input'&&x.inputAction==='up'&&x.key===65)", arg=prior_calls)
                ordered = page.evaluate("n=>window.calls.slice(n).filter(x=>x.action==='input')", prior_calls)
                assert ordered[-3]["inputAction"] == "move" and abs(ordered[-3]["x"]-49151) < 200, ordered
                assert [(x["inputAction"],x["key"]) for x in ordered[-2:]] == [("down",65),("up",65)], ordered
                prior_calls = page.evaluate("window.calls.length")
                page.evaluate("""()=>{
                    const c=document.getElementById('rd-canvas'),r=c.getBoundingClientRect(),now=performance.now.bind(performance);
                    let tick=now();performance.now=()=>tick+=101;
                    c.setPointerCapture=()=>{};c.releasePointerCapture=()=>{};
                    try {
                        for(let i=0;i<100;i++)c.dispatchEvent(new PointerEvent('pointermove',{clientX:r.left+r.width*i/100,clientY:r.top+r.height/2,pointerId:1}));
                        c.dispatchEvent(new PointerEvent('pointerdown',{clientX:r.left+r.width/2,clientY:r.top+r.height/2,button:0,pointerId:1}));
                        c.dispatchEvent(new PointerEvent('pointerup',{clientX:r.left+r.width/2,clientY:r.top+r.height/2,button:0,pointerId:1}));
                    } finally {performance.now=now;}
                }""")
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.action==='input'&&x.inputAction==='up'&&x.button==='left')", arg=prior_calls)
                queued = page.evaluate("n=>window.calls.slice(n).filter(x=>x.action==='input')", prior_calls)
                assert [x["inputAction"] for x in queued] == ["move", "move", "down", "move", "up"], queued
                assert queued[0]["x"] > 64000 and not page.locator("#rd-canvas").is_hidden()
                prior_calls = page.evaluate("window.calls.length")
                page.keyboard.press("Control+c")
                page.wait_for_function("window.clipboardWrites.includes('Remote text')")
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.kind==='key'&&x.inputAction==='up'&&x.key===17)", arg=prior_calls)
                copied = page.evaluate("n=>window.calls.slice(n).filter(x=>x.action==='input').map(x=>[x.kind,x.inputAction,x.key])", prior_calls)
                assert copied == [["key","down",17],["clipboard","copy",None],["key","up",17]], copied
                prior_calls = page.evaluate("window.calls.length")
                page.evaluate("""()=>{
                    const c=document.getElementById('rd-canvas'),clip=new DataTransfer();
                    clip.setData('text/plain','Remote text');
                    c.dispatchEvent(new KeyboardEvent('keydown',{key:'Control',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keydown',{key:'v',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new ClipboardEvent('paste',{clipboardData:clip,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keyup',{key:'v',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keyup',{key:'Control',bubbles:true,cancelable:true}));
                }""")
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.kind==='key'&&x.inputAction==='up'&&x.key===17)", arg=prior_calls)
                remote_paste = page.evaluate("n=>window.calls.slice(n).filter(x=>x.action==='input').map(x=>[x.kind,x.inputAction,x.key])", prior_calls)
                assert remote_paste == [["key","down",17],["key","down",86],["key","up",86],["key","up",17]], remote_paste
                page.evaluate("window.denyClipboard=true;window.remoteText='Another remote text'")
                page.keyboard.press("Control+c")
                page.wait_for_function("document.getElementById('rd-check-clipboard').textContent.includes('permission was denied')")
                prior_calls = page.evaluate("window.calls.length")
                page.evaluate("""()=>{
                    const c=document.getElementById('rd-canvas'),clip=new DataTransfer();
                    clip.setData('text/plain','Stale local text');
                    c.dispatchEvent(new KeyboardEvent('keydown',{key:'Control',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keydown',{key:'v',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new ClipboardEvent('paste',{clipboardData:clip,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keyup',{key:'v',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keyup',{key:'Control',bubbles:true,cancelable:true}));
                }""")
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.kind==='key'&&x.inputAction==='up'&&x.key===17)", arg=prior_calls)
                assert not page.evaluate("n=>window.calls.slice(n).some(x=>x.kind==='clipboard'&&x.inputAction==='set')", prior_calls)
                prior_calls = page.evaluate("window.calls.length")
                page.evaluate("""()=>{
                    const c=document.getElementById('rd-canvas');
                    c.dispatchEvent(new KeyboardEvent('keydown',{key:'Control',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keydown',{key:'v',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keyup',{key:'v',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keyup',{key:'Control',bubbles:true,cancelable:true}));
                }""")
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.kind==='key'&&x.inputAction==='up'&&x.key===17)", arg=prior_calls)
                no_event = page.evaluate("n=>window.calls.slice(n).filter(x=>x.action==='input').map(x=>[x.kind,x.inputAction,x.key])", prior_calls)
                assert no_event == [["key","down",17],["key","down",86],["key","up",86],["key","up",17]], no_event
                page.evaluate("window.failCopy=true")
                prior_calls = page.evaluate("window.calls.length")
                page.keyboard.press("Control+c")
                page.wait_for_function("document.getElementById('rd-check-clipboard').textContent.includes('Remote copy unavailable')")
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.kind==='key'&&x.inputAction==='up'&&x.key===17)", arg=prior_calls)
                assert not page.locator("#rd-canvas").is_hidden()
                page.evaluate("window.failCopy=false")
                page.evaluate("window.denyClipboard=false")
                page.keyboard.press("Control+c")
                page.wait_for_function("window.clipboardWrites.includes('Another remote text')")
                page.evaluate("window.remoteText='Button copy';document.getElementById('rd-clipboard-from').click()")
                page.wait_for_function("window.clipboardWrites.includes('Button copy')")
                prior_calls = page.evaluate("window.calls.length")
                page.evaluate("""()=>{
                    const c=document.getElementById('rd-canvas'),clip=new DataTransfer();
                    clip.setData('text/plain','Local text \\u03a9');
                    c.dispatchEvent(new KeyboardEvent('keydown',{key:'Control',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keydown',{key:'v',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new ClipboardEvent('paste',{clipboardData:clip,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keyup',{key:'v',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keyup',{key:'Control',bubbles:true,cancelable:true}));
                }""")
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.action==='input'&&x.kind==='key'&&x.inputAction==='up'&&x.key===17)", arg=prior_calls)
                pasted = page.evaluate("n=>window.calls.slice(n).filter(x=>x.action==='input')", prior_calls)
                assert [(x["kind"],x["inputAction"],x.get("key")) for x in pasted] == [("key","down",17),("clipboard","set",None),("key","down",86),("key","up",86),("key","up",17)], pasted
                assert pasted[1]["text"] == "Local text Ω"
                prior_calls = page.evaluate("window.calls.length")
                page.evaluate("""()=>{
                    const c=document.getElementById('rd-canvas'),clip=new DataTransfer();
                    clip.setData('text/plain','Ω'.repeat(32768));
                    c.dispatchEvent(new KeyboardEvent('keydown',{key:'Control',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keydown',{key:'v',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new ClipboardEvent('paste',{clipboardData:clip,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keyup',{key:'v',ctrlKey:true,bubbles:true,cancelable:true}));
                    c.dispatchEvent(new KeyboardEvent('keyup',{key:'Control',bubbles:true,cancelable:true}));
                }""")
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.action==='input'&&x.kind==='key'&&x.inputAction==='up'&&x.key===17)", arg=prior_calls)
                assert page.evaluate("n=>window.calls.slice(n).find(x=>x.kind==='clipboard').text.length", prior_calls) == 32768
                prior_calls = page.evaluate("window.calls.length")
                prior_requests = page.evaluate("window.requests.length")
                page.evaluate("""()=>{
                    window.inputDelay=200;const c=document.getElementById('rd-canvas');
                    for(let i=0;i<24;i++){
                        c.dispatchEvent(new KeyboardEvent('keydown',{key:'a',bubbles:true,cancelable:true}));
                        c.dispatchEvent(new KeyboardEvent('keyup',{key:'a',bubbles:true,cancelable:true}));
                    }
                }""")
                page.wait_for_function("n=>window.calls.slice(n).filter(x=>x.action==='input'&&x.key===65).length===48", arg=prior_calls, timeout=3000)
                requests = page.evaluate("n=>window.requests.slice(n).filter(x=>x.action==='input'||x.action==='input-batch')", prior_requests)
                assert len(requests) <= 6 and all(len(x.get("events", [x])) <= 8 for x in requests), requests
                page.evaluate("window.inputDelay=20")
                prior_calls = page.evaluate("window.calls.length")
                page.evaluate("""()=>{
                    const c=document.getElementById('rd-canvas');
                    for(let i=0;i<70;i++)c.dispatchEvent(new KeyboardEvent('keydown',{key:'a',bubbles:true,cancelable:true}));
                }""")
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.action==='release-input') && document.getElementById('rd-loading').hidden", arg=prior_calls)
                assert not page.locator("#rd-canvas").is_hidden()
                prior_calls = page.evaluate("window.calls.length")
                paused = page.evaluate("""()=>{
                    document.getElementById('rd-canvas').dispatchEvent(new PointerEvent('pointercancel',{pointerId:1}));
                    return document.getElementById('rd-keys').disabled;
                }""")
                assert paused
                page.wait_for_function("n=>window.calls.slice(n).some(x=>x.action==='release-input') && document.getElementById('rd-loading').hidden", arg=prior_calls)
                assert page.locator("#rd-keys").is_enabled()
                prior_requests = page.evaluate("window.requests.length")
                page.evaluate("""()=>{
                    window.failNextInput=true;
                    const c=document.getElementById('rd-canvas');
                    for(let i=0;i<12;i++){
                        c.dispatchEvent(new KeyboardEvent('keydown',{key:'a',bubbles:true,cancelable:true}));
                        c.dispatchEvent(new KeyboardEvent('keyup',{key:'a',bubbles:true,cancelable:true}));
                    }
                }""")
                page.wait_for_function("n=>window.requests.slice(n).some(x=>x.action==='release-input') && document.getElementById('rd-loading').hidden", arg=prior_requests)
                failed_batch = page.evaluate("n=>window.requests.slice(n).filter(x=>x.action==='input'||x.action==='input-batch')", prior_requests)
                assert len(failed_batch) == 1 and failed_batch[0]["action"] == "input-batch", failed_batch
                page.locator("#rd-full").click()
                page.wait_for_function("document.fullscreenElement && document.fullscreenElement.id==='rd-workspace'")
                assert page.locator("#rd-bar").is_visible()
                assert page.locator("#rd-status").evaluate("e=>getComputedStyle(e).clipPath==='inset(50%)'")
                assert page.locator("#rd-fps").is_hidden()
                page.wait_for_function("document.getElementById('rd-fps').textContent!=='— FPS'")
                assert page.locator("#rd-hide .rd-toolbar-stats").is_visible()
                assert page.locator("#rd-hide .rd-toolbar-stats").inner_text() == page.locator("#rd-fps").text_content() + " · " + page.locator("#rd-rate").text_content()
                page.locator("#rd-options").click()
                page.locator("#rd-toolbar-stats").uncheck()
                assert page.locator("#rd-hide .rd-toolbar-stats").is_hidden()
                assert page.locator("#rd-fps").is_hidden()
                page.locator("#rd-save").click()
                page.locator("#rd-toolbar-stats").check()
                page.locator("#rd-load").click()
                assert not page.locator("#rd-toolbar-stats").is_checked()
                assert page.locator("#rd-hide .rd-toolbar-stats").is_hidden()
                page.locator("#rd-toolbar-stats").check()
                page.locator("#rd-stats").uncheck()
                assert page.locator("#rd-hide .rd-toolbar-stats").is_visible()
                page.locator("#rd-stats").check()
                page.locator("#rd-settings-close").click()
                fit = page.evaluate("""()=>{
                    const c=document.getElementById('rd-canvas').getBoundingClientRect(),s=document.getElementById('rd-stage').getBoundingClientRect();
                    return c.left>=s.left-1&&c.top>=s.top-1&&c.right<=s.right+1&&c.bottom<=s.bottom+1;
                }""")
                assert fit
                page.locator("#rd-pin").click()
                page.mouse.move(30, 200)
                page.wait_for_function("document.getElementById('rd-toolbar-shell').classList.contains('rd-collapsed')")
                assert page.locator("#rd-reveal").is_visible()
                assert page.locator("#rd-reveal .rd-toolbar-stats").is_visible()
                assert page.locator("#rd-reveal .rd-toolbar-stats").inner_text() == page.locator("#rd-fps").text_content() + " · " + page.locator("#rd-rate").text_content()
                page.mouse.move(450, 2)
                page.wait_for_function("!document.getElementById('rd-toolbar-shell').classList.contains('rd-collapsed')")
                page.locator("#rd-pin").click()
                page.locator("#rd-keys").click()
                page.locator("#rd-key-combination").select_option("win-e")
                prior = page.evaluate("window.calls.filter(x=>x.action==='input').length")
                prior_calls = page.evaluate("window.calls.length")
                page.locator("#rd-keys-send").click()
                page.wait_for_function("n=>window.calls.filter(x=>x.action==='input').length>=n+4", arg=prior)
                keys = page.evaluate("window.calls.filter(x=>x.action==='input').slice(-4).map(x=>[x.inputAction,x.key])")
                assert keys == [["down", 91], ["down", 69], ["up", 69], ["up", 91]]
                actions = page.evaluate("n=>window.calls.slice(n).filter(x=>x.action==='release-input'||x.action==='input').map(x=>x.action)", prior_calls)
                assert actions[:5] == ["release-input", "input", "input", "input", "input"]
                page.locator("#rd-keys").click()
                page.locator("#rd-key-combination").select_option("win")
                prior = page.evaluate("window.calls.filter(x=>x.action==='input').length")
                page.locator("#rd-keys-send").click()
                page.wait_for_function("n=>window.calls.filter(x=>x.action==='input').length>=n+2", arg=prior)
                assert page.evaluate("window.calls.filter(x=>x.action==='input').slice(-2).map(x=>[x.inputAction,x.key])") == [["down",91],["up",91]]
                page.evaluate("document.exitFullscreen()")
                page.wait_for_function("!document.fullscreenElement")
                assert page.locator("#rd-status").is_visible()
                assert page.locator("#rd-hide .rd-toolbar-stats").is_hidden()
                page.locator("#rd-keys").click()
                page.locator("#rd-key-combination").select_option("custom")
                page.locator("#rd-key-ctrl").check()
                page.locator("#rd-key-alt").check()
                page.locator("#rd-custom-key").select_option("46")
                prior = page.evaluate("window.calls.filter(x=>x.action==='input').length")
                page.locator("#rd-keys-send").click()
                assert "not available" in page.locator("#rd-keys-error").inner_text()
                assert page.evaluate("window.calls.filter(x=>x.action==='input').length") == prior
                page.locator("#rd-key-ctrl").uncheck()
                page.locator("#rd-key-alt").uncheck()
                page.locator("#rd-key-win").check()
                page.locator("#rd-key-shift").check()
                page.locator("#rd-custom-key").select_option("83")
                page.locator("#rd-keys-send").click()
                page.wait_for_function("n=>window.calls.filter(x=>x.action==='input').length>=n+6", arg=prior)
                keys = page.evaluate("window.calls.filter(x=>x.action==='input').slice(-6).map(x=>[x.inputAction,x.key])")
                assert keys == [["down",91],["down",16],["down",83],["up",83],["up",16],["up",91]]
            else:
                assert not page.evaluate("window.calls.some(x=>x.action==='input')")
                assert page.locator("#rd-keys").is_disabled()
                assert page.locator("#rd-copy-remote").is_disabled()
            if not page.locator("#rd-options").is_visible():
                page.locator("#rd-reveal").hover()
            page.locator("#rd-options").click()
            page.locator("#rd-monitor").select_option("0")
            page.locator("#rd-settings-close").click()
            page.wait_for_function("window.calls.some(x=>x.action==='frame'&&x.monitor===0)")
            page.wait_for_function("document.getElementById('rd-state').textContent.startsWith('Sharing')")
            if approved:
                page.locator("#rd-control").click()
                page.wait_for_function("document.getElementById('rd-keys').disabled")
                page.locator("#rd-control").click()
                page.wait_for_function("!document.getElementById('rd-keys').disabled")
                page.evaluate("""()=>{
                    const original=window.setTimeout;
                    window.retryDelay=30;
                    window.setTimeout=(fn,ms,...args)=>original(fn,ms===1000?window.retryDelay:ms,...args);
                    window.failFrames=2;window.recoveryStart=window.calls.length;
                }""")
                page.wait_for_function("!document.getElementById('rd-loading').hidden")
                assert page.locator("#rd-keys").is_disabled()
                page.wait_for_function("window.frameFailures===2 && document.getElementById('rd-loading').hidden")
                recovered = page.evaluate("window.calls.slice(window.recoveryStart).filter(x=>x.action==='frame'||x.action==='release-input').map(x=>x.action)")
                assert any(recovered[i:i+2] == ["frame", "release-input"] for i in range(len(recovered)-1)), recovered
                assert page.locator("#rd-keys").is_enabled()
                page.evaluate("window.retryDelay=1000;window.failFrames=100")
                page.wait_for_function("!document.getElementById('rd-reconnect-manual').hidden")
                page.locator("#rd-reconnect-manual").click()
                page.evaluate("window.failFrames=0;window.retryDelay=30")
                page.wait_for_function("document.getElementById('rd-connect-dialog').open && !document.getElementById('rd-submit').disabled")
                page.locator("#rd-submit").click()
                page.wait_for_function("document.getElementById('rd-state').textContent.startsWith('Sharing')")
                assert page.locator("#rd-control").inner_text() == "Full control"
                page.evaluate("window.retryDelay=1000;window.failNextInput=true;window.inputRecoveryStart=window.calls.length")
                page.mouse.click(bounds["x"] + bounds["width"]/2, bounds["y"] + bounds["height"]/2)
                page.wait_for_function("!document.getElementById('rd-loading').hidden")
                assert page.locator("#rd-keys").is_disabled()
                page.wait_for_function("document.getElementById('rd-loading').hidden")
                assert page.evaluate("window.calls.slice(window.inputRecoveryStart).some(x=>x.action==='release-input')")
                assert page.locator("#rd-keys").is_enabled()
                page.evaluate("window.retryDelay=30")
                page.evaluate("window.failFrames=100;window.frameFailures=0")
                page.wait_for_function("document.getElementById('rd-state').textContent.includes('after 5 retries')")
                assert page.evaluate("window.frameFailures") == 6
                assert page.locator("#rd-loading").is_hidden()
                assert page.locator("#rd-help").inner_text() == "Reconnect"
                page.evaluate("window.failFrames=0")
                page.locator("#rd-help").click()
                page.wait_for_function("!document.getElementById('rd-submit').disabled")
                page.locator("#rd-submit").click()
                page.wait_for_function("document.getElementById('rd-state').textContent.startsWith('Sharing')")
                assert page.locator("#rd-control").inner_text() == "Full control"
                page.evaluate("window.failInput=true")
                page.mouse.click(bounds["x"] + bounds["width"] / 2, bounds["y"] + bounds["height"] / 2)
                page.wait_for_function("document.getElementById('rd-canvas').hidden")
                assert "Remote input unavailable" in page.locator("#rd-state").inner_text()
        assert not errors, errors
        page.close()
    browser.close()
print("PASS: automatic viewer sizing, manual profile, approved control, mouse clicks, 429 retry and monitor switching (mock server).")
