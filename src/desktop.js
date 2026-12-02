(()=>{'use strict';
const $=id=>document.getElementById(id);let session=null,lease=null,generation=0,controller=null,timer=null,frames=0,bytes=0,windowStart=0,live=false,connecting=null,totalBytes=0,hostInfo=null,controlEnabled=false,fullControl=false,streamSocket=null,streamActive=false,availableMonitors=[],displayedMonitor=null,desktopSequence=0,needsSignIn=false,recovering=false,retryCount=0;
const nonce=()=>Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('');
const codecNames={jpeg:'JPEG',h264:'H.264',vp8:'VP8'};
const decoderCodecs={h264:'avc1.42C028',vp8:'vp8'};
const decoderSupport=new Map(),failedDecoders=new Set();
const hostEncoders=['','Software (x264)','Software (libvpx)','GPU (NVIDIA NVENC)','GPU (Intel Quick Sync)','GPU (AMD AMF)','GPU (Windows Media Foundation)','GPU (VA-API)'];
function decoderConfig(codec,hint){
 return {codec:decoderCodecs[codec],hardwareAcceleration:hint,optimizeForLatency:true};
}
function decoderHint(codec){
 const hints=$('rd-gpu').value==='auto'?['prefer-hardware','prefer-software','no-preference']:['prefer-software'];
 return hints.find(h=>decoderSupport.get(codec+h)&&!failedDecoders.has(codec+h));
}
function requestedCodec(){
 const codec=$('rd-codec').value;
 return codec!=='jpeg'&&decoderHint(codec)?codec:'jpeg';
}
const hostFallbackMessages={
 1:'FFmpeg was not found on the shared computer. Install it in the LinkScope Desktop Sharing folder.',
 2:'The host is trying another encoder.',
 3:'The installed FFmpeg could not encode the selected codec. Check that the build includes libx264 for H.264 or libvpx for VP8.',
 4:'The captured display size is unsupported by the selected video encoder.'
};
function codecNote(actual,transport,reason){
 const codec=$('rd-codec').value;
 $('rd-gpu').disabled=codec==='jpeg';
 let note='Choose H.264 or VP8 to enable video acceleration.';
 if(codec!=='jpeg'){
  if(!decoderHint(codec))note='Using JPEG. This browser has no available '+codecNames[codec]+' decoder for this setting.';
  else if(transport==='HTTP polling')note='Using JPEG while the viewer is connected over HTTP polling.';
  else if(actual==='JPEG')note='Using JPEG. '+(hostFallbackMessages[reason]||'The host supplied a JPEG frame without a fallback reason. Check that LinkScope and the Session Agent are up to date.');
  else note='The host uses a supported encoder and falls back to software when needed. See Diagnostics for the active encoder.';
 }
 if($('rd-codec-note').textContent!==note)$('rd-codec-note').textContent=note;
 return codec==='jpeg'||actual===codecNames[codec]?'Selected codec active':note;
}
async function checkDecoders(){
 if(window.VideoDecoder&&window.EncodedVideoChunk){
  await Promise.all(Object.keys(decoderCodecs).flatMap(codec=>['prefer-hardware','prefer-software','no-preference'].map(async hint=>{
   try{decoderSupport.set(codec+hint,(await VideoDecoder.isConfigSupported(decoderConfig(codec,hint))).supported);}catch{}
  })));
 }
 codecNote();updateStreamProfile();
}
function profile(){let base;const monitor=Number($('rd-monitor')?$('rd-monitor').value:0),adaptive=$('rd-profile').value==='auto';if(adaptive){const display=availableMonitors.find(m=>m.index===monitor),stage=$('rd-stage'),aspect=display?display.width/display.height:16/9;const fitted=Math.min(stage.clientWidth||window.innerWidth,(stage.clientHeight||window.innerHeight)*aspect);base={width:Math.max(480,Math.min(1920,Math.ceil(fitted*(window.devicePixelRatio||1)))),quality:60};}else if($('rd-profile').value==='custom')base={width:Number($('rd-width').value),quality:Number($('rd-quality').value)};else{const [width,quality]=$('rd-profile').value.split(',').map(Number);base={width,quality};}return {...base,monitor,adaptive,codec:requestedCodec(),gpu:$('rd-gpu').value==='auto',bandwidthKbps:Number($('rd-budget').value)};}
function state(text){$('rd-state').textContent=text;}
function updateDesktopChecks(){
 if($('rd-check-https'))$('rd-check-https').textContent=location.protocol==='https:'?'Passed · HTTPS':'Failed · HTTPS required';
 if($('rd-check-monitor'))$('rd-check-monitor').textContent=$('rd-monitor')?$('rd-monitor').selectedOptions[0].text:'Primary monitor';
}
function showEmpty(title,message){const c=$('rd-canvas');c.getContext('2d').clearRect(0,0,c.width,c.height);c.width=1;c.height=1;c.hidden=true;$('rd-empty').hidden=false;$('rd-heading').textContent=title;$('rd-message').textContent=message;}
function buttons(){ $('rd-full').disabled=!live;$('rd-quick-full').disabled=!live;$('rd-keys').disabled=!live||!fullControl||recovering;$('rd-copy-remote').disabled=!live||!fullControl||recovering;if((!live||recovering)&&$('rd-keys-dialog').open)$('rd-keys-dialog').close();const detached=$('rd-detach');if(live){detached.removeAttribute('href');detached.setAttribute('aria-disabled','true');detached.title='Disconnect first, then open a separate viewer. Active sharing cannot be transferred.';}else{detached.setAttribute('href','/remote-viewer');detached.removeAttribute('aria-disabled');detached.title='Open clean viewer in new tab (connect there before sharing)';} if(!live&&document.fullscreenElement===$('rd-workspace'))document.exitFullscreen().catch(()=>{}); if(!live)revealToolbar(); $('rd-pair').disabled=!session||!session.admin||!session.mfaEnabled||location.protocol!=='https:'||live;$('rd-stop').disabled=!live;$('rd-control').disabled=!live||!controlEnabled||recovering;$('rd-control').setAttribute('aria-pressed',String(fullControl));$('rd-control').textContent=fullControl?'Full control':'View only';$('rd-control').title=controlEnabled?(fullControl?'Switch to view only':'Enable full keyboard and mouse control'):'Full control requires local administrator approval';document.querySelector('.rd-title small').textContent=live?(fullControl?'Unattended · Full control':'Unattended · View only'):'Unattended';if($('rd-clipboard-to'))$('rd-clipboard-to').disabled=!live||!fullControl||recovering;if($('rd-clipboard-from'))$('rd-clipboard-from').disabled=!live||!fullControl||recovering; $('rd-dot').classList.toggle('live',live&&!recovering); }
function loading(message,manual=false){$('rd-loading').hidden=!message;$('rd-loading-message').textContent=message||'';$('rd-reconnect-manual').hidden=!manual;}
function queueFrame(epoch,delay){clearTimeout(timer);timer=setTimeout(()=>{timer=null;frame(epoch);},delay);}
function transient(error){return error.name==='AbortError'||error.name==='TypeError'||[429,502,503,504].includes(error.status);}
function retryFrame(epoch){
 if(!live||epoch!==generation||(recovering&&timer))return;
 if(!recovering){clearTimeout(timer);timer=null;recovering=true;controlEpoch++;cancelPointerMove();clearRemoteCopy();pendingMove=null;pendingBatch=null;pasteShortcut=false;displayedMonitor=null;buttons();if(controller)controller.abort();if(streamSocket){const socket=streamSocket;streamSocket=null;streamActive=false;socket.close();}}
 if(retryCount>=5){disconnect('Connection lost after 5 retries. Reconnect manually.');return;}
 retryCount++;const message='Reconnecting · attempt '+retryCount+' of 5';state(message);loading(message,true);queueFrame(epoch,1000);
}
async function request(action,extra={},signal){const sequence=extra.lease?++desktopSequence:undefined;const response=await fetch('/ui/desktop',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json','X-CSRF-Token':session.csrf,'X-Request-Nonce':nonce()},body:JSON.stringify({action,...profile(),...extra,sequence}),signal});if(!response.ok){let msg='Desktop request refused ('+response.status+').';try{const j=await response.json();if(typeof j.error==='string')msg=j.error;}catch{}let expired=false;if(response.status===403){const check=await fetch('/ui/session',{credentials:'same-origin',cache:'no-store',redirect:'error',signal});expired=check.status===401;if(expired)msg='Your LinkScope sign-in expired. Sign in again and reconnect.';}const error=Error(msg);error.status=response.status;error.sessionExpired=expired;throw error;}return response;}
let fallbackReason='';
function recordFrame(buffer,offset,size,decode,draw,transport,hint){
 const fields={codec:'JPEG',encoder:'Software (JPEG)',decoder:'Browser image decoder',transport:transport==='HTTP polling'&&fallbackReason?transport+' · '+fallbackReason:transport,size:(size/1024).toFixed(1)+' KiB',decode:decode.toFixed(1)+' ms',draw:draw.toFixed(1)+' ms',capture:'Unavailable',encode:'Unavailable'};
 let reason=0;
 const vhead=new DataView(buffer,offset);
 if(vhead.byteLength>15&&vhead.getUint32(0)===0x4c535601){
  fields.codec=vhead.getUint8(4)===1?'H.264':'VP8';
  fields.encoder=hostEncoders[vhead.getUint8(14)]||'Unknown';
  fields.decoder=hint==='prefer-hardware'?'GPU preferred':hint==='prefer-software'?'Software preferred':'Browser automatic';
  fields.capture=vhead.getUint32(6,true)+' ms';fields.encode=vhead.getUint32(10,true)+' ms';
 }else if(buffer.byteLength>=offset+18){
  const v=vhead,segment=v.getUint16(4),signature=v.getUint32(6);
  const extended=segment===15&&signature===0x4c535402&&v.byteLength>=19;
  if(v.getUint32(0)===0xffd8ffef&&((segment===14&&signature===0x4c535401)||extended)){
   if(extended)reason=v.getUint8(18);
   fields.capture=v.getUint32(10,true)+' ms';fields.encode=v.getUint32(14,true)+' ms';
  }
 }
 fields.selection=codecNote(fields.codec,transport,reason);
 for(const [key,value] of Object.entries(fields)){const node=$('rd-diag-'+key);if(node.textContent!==value)node.textContent=value;}
}
async function disconnect(message='Disconnected',notify=true,expired=false){fallbackReason='';const old=lease;++generation;live=false;lease=null;fullControl=false;recovering=false;retryCount=0;displayedMonitor=null;monitorChanging=false;cancelPointerMove();clearRemoteCopy();pendingMove=null;pendingBatch=null;pasteShortcut=false;needsSignIn=expired;if(expired)session=null;streamActive=false;if(streamSocket){try{streamSocket.send(JSON.stringify({action:'disconnect',lease:old||undefined}));}catch{}try{streamSocket.close();}catch{}streamSocket=null;}clearTimeout(timer);timer=null;if(controller)controller.abort();controller=null;loading('');buttons();showEmpty(message,expired?'Sign in again, then reconnect to the approved desktop.':'Connect again when an approved Windows desktop is available.');$('rd-help').textContent=expired?'Sign in again':'Reconnect';state(message);hostInfo=null;totalBytes=0;for(const node of document.querySelectorAll('[id^="rd-diag-"]'))node.textContent='—';$('rd-cursor-dot').hidden=true;stopScroll();if($('rd-full-warning').open)$('rd-full-warning').close();for(const [id,t] of [['rd-resolution','—'],['rd-fps','— FPS'],['rd-rate','— KiB/s'],['rd-latency','— ms']])$(id).textContent=t;updateInfo();if(old&&notify&&!expired){const stop=new AbortController(),deadline=setTimeout(()=>stop.abort(),2000);try{await request('disconnect',{lease:old},stop.signal);}catch{}finally{clearTimeout(deadline);}}}
async function frame(epoch){if(!live||epoch!==generation||streamSocket)return;controller=new AbortController();const begin=performance.now(),pending=controller,deadline=setTimeout(()=>pending.abort(),5000),monitor=Number($('rd-monitor').value);let resumed=false,paceMs=0;try{const response=await request('frame',{lease,monitor},pending.signal);const blob=await response.blob();if(blob.size>2097152||blob.type!=='image/jpeg')throw Error('Invalid desktop frame.');const cap=Number($('rd-budget').value);paceMs=cap?Math.min(4000,blob.size*8/cap):0;
const header=await blob.slice(0,19).arrayBuffer(),decodeStart=performance.now(),bitmap=await createImageBitmap(blob),decoded=performance.now();try{if(epoch!==generation||!live)return;if(monitor!==Number($('rd-monitor').value)){queueFrame(epoch,260);return;}if(bitmap.width>1920||bitmap.height>1080)throw Error('Invalid frame dimensions.');if(recovering){await inputQueue;if(epoch!==generation||!live)return;if(fullControl)await request('release-input',{lease},pending.signal);if(epoch!==generation||!live)return;if(monitor!==Number($('rd-monitor').value)){queueFrame(epoch,260);return;}recovering=false;retryCount=0;resumed=true;buttons();}const canvas=$('rd-canvas');if(canvas.width!==bitmap.width||canvas.height!==bitmap.height){canvas.width=bitmap.width;canvas.height=bitmap.height;}const drawStart=performance.now();canvas.getContext('2d',{alpha:false}).drawImage(bitmap,0,0);
recordFrame(header,0,blob.size,decoded-decodeStart,performance.now()-drawStart,'HTTP polling');displayedMonitor=monitor;loading('');applyZoom();canvas.hidden=false;$('rd-empty').hidden=true;$('rd-resolution').textContent=bitmap.width+' × '+bitmap.height;frames++;bytes+=blob.size;totalBytes+=blob.size;const elapsed=performance.now()-windowStart;if(elapsed>=1000){$('rd-fps').textContent=(frames*1000/elapsed).toFixed(1)+' FPS';$('rd-rate').textContent=(bytes*1000/elapsed/1024).toFixed(0)+' KiB/s';frames=0;bytes=0;windowStart=performance.now();}$('rd-latency').textContent=Math.round(performance.now()-begin)+' ms';state(fullControl?'Sharing · full control':'Sharing · view only');updateInfo();}finally{bitmap.close();}
if(epoch===generation&&live){if(resumed)startStream();if(!streamSocket)queueFrame(epoch,Math.max(1,Math.max(paceMs,1000/Math.min(10,Number($('rd-target').value)))-(performance.now()-begin)));}}catch(e){if(epoch===generation&&live){if(transient(e))retryFrame(epoch);else await disconnect(e.message||'Desktop connection lost',true,e.sessionExpired===true);}}finally{clearTimeout(deadline);if(controller===pending)controller=null;}}
function startStream(){
 if(location.protocol!=='https:'||!live||streamSocket)return;
 const url=(location.protocol==='https:'?'wss://':'ws://')+location.host+'/ui/desktop-stream';
 let socket;
 try{socket=new WebSocket(url);}catch{fallbackReason='WebSocket could not be opened.';if($('rd-check-transport'))$('rd-check-transport').textContent='Fallback · HTTP polling';queueFrame(generation,300);return;}
 streamSocket=socket;socket.binaryType='arraybuffer';
 socket.onopen=()=>{
  if(!live||streamSocket!==socket)return;
  if($('rd-check-transport'))$('rd-check-transport').textContent='Connecting · WSS';
  socket.send(JSON.stringify({action:'stream',lease,...profile(),targetFps:Number($('rd-target').value)}));
 };
 let watchdog=null,decodeTimer=null,decoder=null,activeCodec='',activeHint='',lastSequence=0,lastAck=0;
 let jpegBusy=false,latestJpeg=null;
 const pendingVideo=new Map();
 const connected=()=>live&&streamSocket===socket;
 function acknowledge(sequence){
  if(connected()&&socket.readyState===WebSocket.OPEN&&sequence>lastAck){
   lastAck=sequence;socket.send(JSON.stringify({action:'ack',sequence}));
  }
 }
 function watchStream(){clearTimeout(watchdog);watchdog=setTimeout(()=>socket.close(),8000);}
 function closeDecoder(){
  clearTimeout(decodeTimer);decodeTimer=null;
  const old=decoder;decoder=null;activeCodec='';activeHint='';pendingVideo.clear();
  if(old&&old.state!=='closed')old.close();
 }
 function decoderFailed(codec,hint){
  if(!connected())return;
  failedDecoders.add(codec+hint);closeDecoder();acknowledge(lastSequence);
  updateStreamProfile();codecNote();
 }
 function watchDecoder(){
  clearTimeout(decodeTimer);decodeTimer=null;
  if(pendingVideo.size)decodeTimer=setTimeout(()=>decoderFailed(activeCodec,activeHint),1800);
 }
 function drawFrame(image,width,height,item,hint){
  const {data,monitor,sequence,decodeStart}=item,decoded=performance.now(),size=data.byteLength-12;
  if(!connected()||sequence<=lastAck)return;
  if(monitor!==Number($('rd-monitor').value)){acknowledge(sequence);return;}
  if(width<1||height<1||width>1920||height>1080)throw Error('Invalid desktop frame dimensions.');
    const canvas=$('rd-canvas');
    if(canvas.width!==width||canvas.height!==height){canvas.width=width;canvas.height=height;}
    const drawStart=performance.now();canvas.getContext('2d',{alpha:false}).drawImage(image,0,0);
    recordFrame(data,12,size,decoded-decodeStart,performance.now()-drawStart,'Secure WebSocket',hint);displayedMonitor=monitor;applyZoom();
    loading('');canvas.hidden=false;$('rd-empty').hidden=true;$('rd-resolution').textContent=width+' × '+height;
    frames++;bytes+=size;totalBytes+=size;
    const elapsed=performance.now()-windowStart;
    if(elapsed>=1000){$('rd-fps').textContent=(frames*1000/elapsed).toFixed(1)+' FPS';$('rd-rate').textContent=(bytes*1000/elapsed/1024).toFixed(0)+' KiB/s';frames=0;bytes=0;windowStart=performance.now();}
    $('rd-latency').textContent=Math.round(decoded-decodeStart)+' ms';state(fullControl?'Sharing · full control':'Sharing · view only');streamActive=true;updateInfo();if($('rd-check-transport'))$('rd-check-transport').textContent='Passed · WSS';acknowledge(sequence);
 }
 async function renderJpeg(){
  if(jpegBusy)return;
  jpegBusy=true;
  try{
   while(latestJpeg&&connected()){
    const item=latestJpeg;latestJpeg=null;
    const blob=new Blob([new Uint8Array(item.data,12)],{type:'image/jpeg'});
    const bitmap=await createImageBitmap(blob);
    try{if(!decoder)drawFrame(bitmap,bitmap.width,bitmap.height,item);}finally{bitmap.close();}
   }
  }catch{if(connected())socket.close();}finally{jpegBusy=false;}
 }
 function acceptVideo(item,header){
  const codec=header.getUint8(16)===1?'h264':'vp8',key=header.getUint8(17)===1,hint=decoderHint(codec);
  latestJpeg=null;
  if(!hint||codec!==requestedCodec()){closeDecoder();acknowledge(item.sequence);return;}
  if(!decoder||activeCodec!==codec||activeHint!==hint){
   closeDecoder();
   if(!key){acknowledge(item.sequence);return;}
   activeCodec=codec;activeHint=hint;
   try{
    const instance=new VideoDecoder({
     output(image){
      try{
       if(decoder!==instance||!connected())return;
       const frame=pendingVideo.get(image.timestamp);
       if(frame){pendingVideo.delete(image.timestamp);drawFrame(image,image.displayWidth,image.displayHeight,frame,hint);watchDecoder();}
      }catch{socket.close();}finally{image.close();}
     },
     error(){if(decoder===instance)decoderFailed(codec,hint);}
    });
    decoder=instance;decoder.configure(decoderConfig(codec,hint));
   }catch{decoderFailed(codec,hint);return;}
  }
  if(pendingVideo.size>=8){decoderFailed(codec,hint);return;}
  // The host sends presentation-ordered packets without B-frames. Do not drop reference frames.
  const timestamp=item.sequence*1000;
  pendingVideo.set(timestamp,item);
  try{
   decoder.decode(new EncodedVideoChunk({type:key?'key':'delta',timestamp,data:new Uint8Array(item.data,27)}));
   if(!decodeTimer)watchDecoder();
  }catch{decoderFailed(codec,hint);}
 }
 watchStream();
 socket.onmessage=event=>{
  if(!connected())return;
  try{
   const data=event.data;
   if(!(data instanceof ArrayBuffer)||data.byteLength<16||data.byteLength>2097164)throw Error();
   const header=new DataView(data),monitor=header.getInt32(0,true);
   const sequence=header.getUint32(4,true)+header.getUint32(8,true)*4294967296;
   if(!Number.isSafeInteger(sequence)||sequence<=lastSequence)throw Error();
   lastSequence=sequence;watchStream();
   const item={data,monitor,sequence,decodeStart:performance.now()};
   if(header.getUint32(12)===0x4c535601){
    if(data.byteLength<=27||![1,2].includes(header.getUint8(16))||header.getUint8(17)>1)throw Error();
    acceptVideo(item,header);
   }else{
    if(decoder)closeDecoder();
    if(monitor!==Number($('rd-monitor').value)){acknowledge(sequence);return;}
    latestJpeg=item;renderJpeg();
   }
  }catch{socket.close();}
 };
 socket.onclose=()=>{
  latestJpeg=null;closeDecoder();clearTimeout(watchdog);if(streamSocket===socket){const wasActive=streamActive;fallbackReason=wasActive?'WebSocket stream interrupted.':'WebSocket streaming unavailable.';streamSocket=null;streamActive=false;if($('rd-check-transport'))$('rd-check-transport').textContent='Fallback: HTTP polling';if(live){if(wasActive)retryFrame(generation);else queueFrame(generation,300);}}
 };
 socket.onerror=()=>{try{socket.close();}catch{}};
}
// A readiness check is read-only and uses the same licensed/MFA/CSRF/replay gate as capture.
let readinessAttempt=null,ready=false;
let preferredMonitor=null;
function showMonitors(monitors){
 if(!Array.isArray(monitors)||!monitors.length||monitors.length>64||monitors.some((m,i)=>!m||m.index!==i||!Number.isInteger(m.width)||m.width<1||!Number.isInteger(m.height)||m.height<1))throw Error('Desktop monitor information is unavailable. Update the desktop agent.');
 availableMonitors=monitors;
 const select=$('rd-monitor'),selected=preferredMonitor;
 select.replaceChildren(...monitors.map(m=>{const supported=m.width*m.height<=16000000,option=new Option('Display '+(m.index+1)+(m.primary?' · primary':'')+' · '+m.width+' × '+m.height+(supported?'':' · unsupported (over 16 megapixels)'),String(m.index));option.disabled=!supported;return option;}));
 const supported=monitors.filter(m=>m.width*m.height<=16000000);
 const chosen=supported.find(m=>String(m.index)===selected)||supported.find(m=>m.primary)||supported[0];
 if(!chosen)throw Error('No supported display: the desktop agent supports monitors up to 16 megapixels.');
 select.value=String(chosen.index);preferredMonitor=select.value;syncProfile();
}
async function checkReadiness(){
 if($('rd-pair').disabled||live||connecting||readinessAttempt)return;
 const button=$('rd-check-ready'),result=$('rd-ready-result'),attempt=new AbortController();readinessAttempt=attempt;ready=false;button.disabled=true;$('rd-submit').disabled=true;result.textContent='Checking Windows console…';
 const deadline=setTimeout(()=>attempt.abort(),4500);
 const messages={'no-console':'No active physical console. Pre-login access is unavailable.','inactive-console':'The console is not active. Capture readiness is not established.','no-user':'No signed-in console user detected. Pre-login access is unavailable.','user-present':'Open LinkScope Desktop Sharing from the Windows Start menu on the shared computer while signed into the approved account, then refresh.','unknown':'Console state could not be verified using the restricted service account.'};
 try{const response=await request('status',{},attempt.signal),data=await response.json();if(readinessAttempt!==attempt||attempt.signal.aborted)return;ready=data.unattended===true&&data.agentVerified===true;if(ready)showMonitors(data.monitors);controlEnabled=data.controlPolicy===true&&ready;if($('rd-check-console'))$('rd-check-console').textContent=ready?'Passed · signed-in/unlocked':(data.console==='no-user'?'Failed · no signed-in user':'Failed · console unavailable');if($('rd-check-agent'))$('rd-check-agent').textContent=data.agentVerified?'Passed · verified agent':'Failed · agent unavailable';  if($('rd-check-control'))$('rd-check-control').textContent=data.controlPolicy?'Passed · policy approved':'Failed · view only only';if(data.development&&$('rd-check-https'))$('rd-check-https').textContent='Development bypass · loopback HTTP';updateDesktopChecks();result.textContent=ready?('Approved desktop ready.'+(controlEnabled?' Full control will be enabled on connection.':' View only is available; full control is not approved.')):data.managedPolicy===false?'Desktop access needs approval on the shared computer. In LinkScope Setup, open Advanced / manual and choose Unattended desktop access.':Object.prototype.hasOwnProperty.call(messages,data.console)?messages[data.console]:messages.unknown;}
 catch(e){if(readinessAttempt===attempt){ready=false;controlEnabled=false;result.textContent=e.name==='AbortError'?'Readiness check timed out.':'Readiness unavailable: '+(e.message||'request failed');}}
 finally{clearTimeout(deadline);if(readinessAttempt===attempt){readinessAttempt=null;button.disabled=false;$('rd-submit').disabled=!ready;}}
}
$('rd-check-ready').onclick=checkReadiness;
function openConnect(){if($('rd-pair').disabled)return;ready=false;$('rd-submit').disabled=true;$('rd-connect-error').textContent='';$('rd-ready-result').textContent='Not checked. Refresh to check the remote Windows console.';$('rd-connect-dialog').showModal();checkReadiness();}
// Viewer toolbar is an overlay, not a row that consumes desktop space.
const toolbar=$('rd-toolbar-shell'), bar=$('rd-bar'), reveal=$('rd-reveal');let hideTimer=null,pinned=false;
const toolbarStats=[reveal,$('rd-hide')].map(button=>{const span=document.createElement('span');span.className='rd-toolbar-stats';span.setAttribute('aria-hidden','true');button.append(span);return span;});
function updateToolbarStats(){const fps=$('rd-fps').textContent,rate=$('rd-rate').textContent,visible=document.fullscreenElement===$('rd-workspace')&&$('rd-toolbar-stats').checked;for(const [i,button] of [reveal,$('rd-hide')].entries()){toolbarStats[i].textContent=fps+' · '+rate;const label=i===0?'Show remote connection toolbar':'Hide toolbar';button.setAttribute('aria-label',label+(visible?'. '+fps+', frame throughput '+rate:''));button.title=label+(visible?' · '+fps+' · '+rate:'');}}
function revealToolbar(){clearTimeout(hideTimer);hideTimer=null;toolbar.classList.remove('rd-collapsed');reveal.setAttribute('aria-expanded','true');}
function hideToolbar(){clearTimeout(hideTimer);hideTimer=null;toolbar.classList.add('rd-collapsed');reveal.setAttribute('aria-expanded','false');}
function scheduleHide(){clearTimeout(hideTimer);hideTimer=null;if(live&&!pinned)hideTimer=setTimeout(()=>{hideTimer=null;if(!pinned&&!$('rd-settings').open&&!$('rd-connect-dialog').open&&!bar.matches(':hover')&&!bar.querySelector(':focus-visible'))hideToolbar();},650);}
reveal.onclick=()=>{revealToolbar();(live?$('rd-options'):$('rd-pair')).focus();};reveal.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();reveal.click();}};
function pin(value){pinned=value;$('rd-pin').setAttribute('aria-pressed',String(value));$('rd-pin').title=value?'Unpin toolbar':'Pin toolbar';$('rd-pin').setAttribute('aria-label',$('rd-pin').title);if(value)revealToolbar();else scheduleHide();}
$('rd-pin').onclick=()=>pin(!pinned);
$('rd-hide').onclick=()=>{pin(false);document.activeElement.blur();hideToolbar();};
toolbar.addEventListener('pointerenter',revealToolbar);toolbar.addEventListener('pointerleave',scheduleHide);
bar.addEventListener('focusin',revealToolbar);bar.addEventListener('focusout',scheduleHide);
document.addEventListener('pointermove',e=>{const rect=$('rd-workspace').getBoundingClientRect();if(e.clientY>=rect.top&&e.clientY<=rect.top+16&&Math.abs(e.clientX-(rect.left+rect.width/2))<=Math.min(rect.width/2,280))revealToolbar();else if(!bar.matches(':hover')&&live&&!hideTimer)scheduleHide();});
document.addEventListener('fullscreenchange',()=>{updateToolbarStats();if(!document.fullscreenElement&&live)scheduleHide();});
$('rd-settings').addEventListener('close',scheduleHide);$('rd-settings-close').onclick=()=>$('rd-settings').close();
$('rd-pair').onclick=openConnect;$('rd-help').onclick=()=>{if(needsSignIn)location.assign('/login');else openConnect();};$('rd-stop').onclick=()=>disconnect();$('rd-options').onclick=()=>{updateInfo();$('rd-settings').showModal();};
$('rd-reconnect-manual').onclick=async()=>{await disconnect('Reconnecting manually');openConnect();};
const prefKey='linkscope.desktop.display.v108', defaults={'rd-codec':'jpeg','rd-gpu':'auto','rd-profile':'1920,80','rd-width':'1280','rd-quality':'60','rd-monitor':'0','rd-target':'30','rd-budget':'0','rd-scale':'fit','rd-zoom':'100','rd-render':'smooth','rd-cursor':'arrow','rd-scroll':false,'rd-warn-full':false,'rd-stats':true,'rd-toolbar-stats':true};
function applyZoom(){const c=$('rd-canvas'), zoom=$('rd-scale').value==='zoom'?Number($('rd-zoom').value)/100:0;c.style.width=zoom?Math.round(c.width*zoom)+'px':'';c.style.height=zoom?Math.round(c.height*zoom)+'px':'';}
function applyDisplay(){const stage=$('rd-stage'),scale=$('rd-scale').value,cursor=$('rd-cursor').value;stage.classList.toggle('actual',scale==='actual');stage.classList.toggle('rd-stretch',scale==='stretch');stage.classList.toggle('rd-zoom',scale==='zoom');stage.classList.toggle('rd-sharp',$('rd-render').value==='sharp');stage.classList.toggle('rd-crosshair',cursor==='crosshair');stage.classList.toggle('rd-hidden-cursor',cursor==='hidden');stage.classList.toggle('rd-dot-cursor',cursor==='dot');$('rd-cursor-dot').hidden=true;$('rd-zoom').disabled=scale!=='zoom';$('rd-zoom-value').textContent=$('rd-zoom').value+'%';$('rd-status').classList.toggle('rd-no-stats',!$('rd-stats').checked);$('rd-workspace').classList.toggle('rd-toolbar-no-stats',!$('rd-toolbar-stats').checked);updateToolbarStats();applyZoom();}
function syncProfile(){codecNote();const custom=$('rd-profile').value==='custom',automatic=$('rd-profile').value==='auto';if(!custom){const p=profile();if(!automatic)$('rd-width').value=String(p.width);$('rd-quality').value=String(p.quality);}$('rd-width').disabled=!custom;$('rd-quality').disabled=!custom;$('rd-quality-value').textContent=$('rd-quality').value;$('rd-auto-width').textContent=automatic?'Automatic maximum width: '+profile().width+' px; reduced when needed for speed.':'';}
function prefs(){const out={};for(const key of Object.keys(defaults)){const el=$(key);out[key]=el.type==='checkbox'?el.checked:el.value;}return out;}
function restore(obj){const previous=$('rd-monitor').value;for(const key of Object.keys(defaults)){const el=$(key),v=obj&&obj[key],fallback=defaults[key];if(el.type==='checkbox')el.checked=typeof v==='boolean'?v:fallback;else if(el.tagName==='SELECT'){const options=Array.from(el.options).filter(o=>!o.disabled);el.value=options.some(o=>o.value===v)?v:options.some(o=>o.value===fallback)?fallback:options.length?options[0].value:'';}else{const n=Number(v);el.value=typeof v==='string'&&v.trim()&&Number.isInteger(n)&&n>=Number(el.min)&&n<=Number(el.max)&&(n-Number(el.min))%Number(el.step)===0?String(n):fallback;}}syncProfile();applyDisplay();if(previous!==$('rd-monitor').value&&$('rd-monitor').onchange)$('rd-monitor').onchange();}
function loadPrefs(report){try{const raw=localStorage.getItem(prefKey);if(!raw){if(report)$('rd-pref-status').textContent='No saved preferences on this browser.';return;}const saved=JSON.parse(raw);preferredMonitor=typeof saved['rd-monitor']==='string'?saved['rd-monitor']:null;restore(saved);if(report)$('rd-pref-status').textContent='Saved display preferences loaded.';}catch{if(report)$('rd-pref-status').textContent='Saved preferences unavailable.';}}
$('rd-save').onclick=()=>{try{localStorage.setItem(prefKey,JSON.stringify(prefs()));$('rd-pref-status').textContent='Display preferences saved on this browser.';}catch{$('rd-pref-status').textContent='Browser storage unavailable. Preferences were not saved.';}};
$('rd-load').onclick=()=>{loadPrefs(true);matchTask();updateStreamProfile();};$('rd-reset').onclick=()=>{preferredMonitor=null;restore(defaults);matchTask();updateStreamProfile();$('rd-pref-status').textContent='Defaults restored for this viewer. Save to persist them.';};
const taskSettings={
 high:['1920,80','30','smooth','0','High detail for everyday desktop work.'],
 text:['1920,85','10','sharp','0','Prioritizes text detail over motion.'],
 motion:['1280,60','30','smooth','0','Smaller frames for smoother scrolling.'],
 low:['640,40','4','smooth','512','Smaller frames with a 512 kbit/s payload target.']
};
const taskKeys=['rd-profile','rd-target','rd-render','rd-budget'];
const namedKey='linkscope.desktop.named.v1';
function namedProfiles(){
 const raw=JSON.parse(localStorage.getItem(namedKey)||'[]');
 return Array.isArray(raw)?raw.filter(p=>p&&typeof p.name==='string'&&p.settings&&typeof p.settings==='object').slice(0,32):[];
}
function displayTask(id,description){
 $('rd-task').value=id;$('rd-task-description').textContent=description;
 $('rd-remove-profile').hidden=!id.startsWith('saved:');
}
function listProfiles(){
 const select=$('rd-task');for(const opt of Array.from(select.options))if(opt.value.startsWith('saved:'))opt.remove();
 try{for(const p of namedProfiles())select.add(new Option(p.name,'saved:'+p.name));}catch{}
}
function matchTask(){
 const current=prefs();
 try{
  const match=namedProfiles().find(p=>Object.keys(defaults).every(k=>current[k]===p.settings[k]));
  if(match){displayTask('saved:'+match.name,'Saved on this browser.');return;}
 }catch{}
 for(const [id,p] of Object.entries(taskSettings)){
  if(taskKeys.every((k,i)=>current[k]===p[i])){displayTask(id,p[4]);return;}
 }
 displayTask('custom','Using your current display and streaming settings.');
}
$('rd-task').onchange=()=>{
 const id=$('rd-task').value;
 try{
  if(id.startsWith('saved:')){
   const p=namedProfiles().find(x=>x.name===id.slice(6));if(!p)throw Error('Profile no longer available.');
   preferredMonitor=p.settings['rd-monitor'];restore(p.settings);displayTask(id,'Saved on this browser.');
  }else{
   const p=taskSettings[id];if(!p)return;
   taskKeys.forEach((key,i)=>$(key).value=p[i]);syncProfile();applyDisplay();displayTask(id,p[4]);
  }
  updateStreamProfile();$('rd-pref-status').textContent='Profile applied to this viewer.';
 }catch(e){$('rd-pref-status').textContent=e.message;}
};
$('rd-store-profile').onclick=()=>{
 const name=$('rd-name').value.trim();if(!name){$('rd-pref-status').textContent='Enter a profile name.';$('rd-name').focus();return;}
 try{
  const profiles=namedProfiles(),index=profiles.findIndex(p=>p.name===name),item={name,settings:prefs()};
  if(index<0){if(profiles.length>=32)throw Error('Delete a saved profile to make room.');profiles.push(item);}else profiles[index]=item;
  localStorage.setItem(namedKey,JSON.stringify(profiles));listProfiles();displayTask('saved:'+name,'Saved on this browser.');$('rd-name').value='';$('rd-pref-status').textContent='Profile saved.';
 }catch(e){$('rd-pref-status').textContent=e.message;}
};
$('rd-remove-profile').onclick=()=>{
 const name=$('rd-task').value.slice(6);
 try{localStorage.setItem(namedKey,JSON.stringify(namedProfiles().filter(p=>p.name!==name)));listProfiles();matchTask();$('rd-pref-status').textContent='Saved profile deleted.';}catch(e){$('rd-pref-status').textContent=e.message;}
};
for(const tab of document.querySelectorAll('[data-rd-page]'))tab.onclick=()=>{
 for(const b of document.querySelectorAll('[data-rd-page]')){
  const selected=b===tab;b.setAttribute('aria-pressed',String(selected));$('rd-page-'+b.dataset.rdPage).hidden=!selected;
 }
};
$('rd-settings').addEventListener('change',e=>{if(e.target.id in defaults)matchTask();});
$('rd-codec').onchange=$('rd-gpu').onchange=()=>{failedDecoders.clear();codecNote();updateStreamProfile();};
$('rd-budget').onchange=()=>updateStreamProfile();
$('rd-probe').onclick=async()=>{
 const b=$('rd-probe'),label=$('rd-diag-roundtrip'),epoch=generation;
 b.disabled=true;label.textContent='Measuring…';const start=performance.now(),abort=new AbortController(),timeout=setTimeout(()=>abort.abort(),5000);
 try{
  const response=await fetch('/ui/session',{credentials:'same-origin',cache:'no-store',redirect:'error',signal:abort.signal});
  if(!response.ok)throw Error();await response.arrayBuffer();
  if(epoch===generation)label.textContent=Math.round(performance.now()-start)+' ms (includes server time)';
 }catch{if(epoch===generation)label.textContent='Probe unavailable';}finally{clearTimeout(timeout);b.disabled=false;}
};
let profileQueue=Promise.resolve();
function updateStreamProfile(){if(!live||!streamSocket)return;const epoch=generation,currentLease=lease,selection={...profile(),targetFps:Number($('rd-target').value)};profileQueue=profileQueue.then(async()=>{if(live&&epoch===generation&&currentLease===lease)await request('profile',{lease:currentLease,...selection});}).catch(e=>{if(epoch===generation)state(e.message||'Display update failed');});}
let resizeTimer=null;
function adaptViewer(){if($('rd-profile').value!=='auto')return;clearTimeout(resizeTimer);resizeTimer=setTimeout(()=>{syncProfile();updateStreamProfile();},250);}
if(window.ResizeObserver)new ResizeObserver(adaptViewer).observe($('rd-stage'));
window.addEventListener('resize',adaptViewer);
for(const id of ['rd-scale','rd-render','rd-stats','rd-toolbar-stats','rd-cursor','rd-scroll'])$(id).onchange=applyDisplay;$('rd-zoom').oninput=applyDisplay;$('rd-profile').onchange=()=>{syncProfile();const targets={'480,30':'1','640,40':'2','1280,60':'15','1920,80':'30','1920,85':'15'};if(targets[$('rd-profile').value])$('rd-target').value=targets[$('rd-profile').value];updateStreamProfile();};$('rd-quality').oninput=syncProfile;$('rd-quality').onchange=updateStreamProfile;$('rd-width').onchange=updateStreamProfile;$('rd-target').onchange=updateStreamProfile;
function updateInfo(){const fields={'rd-info-host':location.host||'Unavailable','rd-info-machine':hostInfo&&hostInfo.computer||'—','rd-info-os':hostInfo&&hostInfo.windows||'—','rd-info-transport':location.protocol==='https:'?'HTTPS':location.protocol==='http:'?'HTTP (not encrypted)':'Unavailable','rd-info-size':$('rd-resolution').textContent,'rd-info-fps':$('rd-fps').textContent,'rd-info-rate':$('rd-rate').textContent,'rd-info-latency':$('rd-latency').textContent,'rd-info-total':live?(totalBytes/1024).toFixed(1)+' KiB':'—','rd-perm-view':live?(fullControl?'Active · full control':'Active · view only'):'Not connected'};for(const [id,value] of Object.entries(fields))$(id).textContent=value;$('rd-info-latency').previousElementSibling.textContent=streamActive?'Decode time':'Request + decode';$('rd-latency').title=streamActive?'Browser frame decode time, not network RTT':'Frame request and decode duration, not network RTT';updateToolbarStats();}
const stage=$('rd-stage'),dot=$('rd-cursor-dot');let scrollVector=[0,0],scrollLoop=null;
function stopScroll(){scrollVector=[0,0];if(scrollLoop!==null){cancelAnimationFrame(scrollLoop);scrollLoop=null;}}
function scrollTick(){if(!live||document.fullscreenElement||$('rd-settings').open||!$('rd-scroll').checked||!['zoom','actual'].includes($('rd-scale').value)){stopScroll();return;}stage.scrollBy(scrollVector[0],scrollVector[1]);scrollLoop=requestAnimationFrame(scrollTick);}
stage.addEventListener('pointermove',e=>{dot.hidden=!live||$('rd-cursor').value!=='dot'||e.target!==$('rd-canvas');if(!dot.hidden){dot.style.left=e.clientX+'px';dot.style.top=e.clientY+'px';}if(!live||document.fullscreenElement||!$('rd-scroll').checked||!['zoom','actual'].includes($('rd-scale').value)){stopScroll();return;}const r=stage.getBoundingClientRect(),edge=28;scrollVector=[e.clientX-r.left<edge?-8:r.right-e.clientX<edge?8:0,e.clientY-r.top<edge?-8:r.bottom-e.clientY<edge?8:0];if(scrollVector.some(Boolean)){if(scrollLoop===null)scrollLoop=requestAnimationFrame(scrollTick);}else stopScroll();});stage.addEventListener('pointerleave',()=>{dot.hidden=true;stopScroll();});document.addEventListener('fullscreenchange',()=>{dot.hidden=true;stopScroll();});
async function enterFullscreen(){try{if(document.fullscreenElement)await document.exitFullscreen();else if(live)await $('rd-workspace').requestFullscreen();else state('Connect before entering fullscreen.');}catch{state('Fullscreen unavailable in this browser.');}}
$('rd-quick-full').onclick=()=>{$('rd-settings').close();$('rd-full').click();};
$('rd-full').onclick=()=>{if(live&&!document.fullscreenElement&&$('rd-warn-full').checked)$('rd-full-warning').showModal();else enterFullscreen();};$('rd-full-confirm').onclick=()=>{$('rd-full-warning').close();enterFullscreen();};
$('rd-control').onclick=async()=>{
 if(!live||!controlEnabled)return;
 const enable=!fullControl;controlEpoch++;cancelPointerMove();clearRemoteCopy();pendingMove=null;pendingBatch=null;pasteShortcut=false;fullControl=false;buttons();$('rd-control').disabled=true;
 try{const r=await request('control',{lease,control:enable});const d=await r.json();fullControl=d.control===true;buttons();updateInfo();state(fullControl?'Sharing · full control':'Sharing · view only');if(fullControl)$('rd-canvas').focus();}
 catch(e){await disconnect(e.message||'Full control unavailable',true,e.sessionExpired===true);}
};
let clipboardFeedbackTimer=null;
function clipboardStatus(message){state(message);if($('rd-check-clipboard'))$('rd-check-clipboard').textContent=message;const feedback=$('rd-clipboard-feedback');feedback.textContent=message;feedback.hidden=false;clearTimeout(clipboardFeedbackTimer);clipboardFeedbackTimer=setTimeout(()=>{feedback.hidden=true;},6000);}
if($('rd-clipboard-to'))$('rd-clipboard-to').onclick=async()=>{
 if(!live||!fullControl)return;
 try{
  if(!navigator.clipboard||!navigator.clipboard.readText)throw Error('Browser clipboard read permission is unavailable.');
  const text=await navigator.clipboard.readText();
  if(text.length>32768)throw Error('Clipboard payload exceeds 32 KiB.');
  clearRemoteCopy();
  await queuedClipboard('set',{text});
  state('Local plain text copied to remote clipboard.');if($('rd-check-clipboard'))$('rd-check-clipboard').textContent='Passed · local text sent';
 }catch(e){clipboardStatus(e.message||'Clipboard copy to remote was refused');}
};
async function copyRemoteTextLocally(){
 if(!live||!fullControl)return;
 try{
  const epoch=generation,control=controlEpoch;
  const r=await queuedClipboard('get');
  const d=await r.json();
  if(typeof d.text!=='string'||d.text.length>32768)throw Error('Remote clipboard payload was unavailable.');
  if(!navigator.clipboard||!navigator.clipboard.writeText)throw Error('Browser clipboard write permission is unavailable.');
  if(!live||!fullControl||recovering||epoch!==generation||control!==controlEpoch)throw Error('Desktop control changed before clipboard transfer.');
  await navigator.clipboard.writeText(d.text);
  if(!live||!fullControl||recovering||epoch!==generation||control!==controlEpoch)return;
  remoteCopyVersion++;remoteCopyPreferred=true;remoteCopySynced=true;remoteCopyText=d.text;
  clipboardStatus('Remote plain text copied to local clipboard.');if($('rd-check-clipboard'))$('rd-check-clipboard').textContent='Passed · remote text received';
 }catch(e){clipboardStatus(e.message||'Clipboard copy from remote was refused');}
}
if($('rd-clipboard-from'))$('rd-clipboard-from').onclick=copyRemoteTextLocally;
$('rd-copy-remote').onclick=copyRemoteTextLocally;
const canvas=$('rd-canvas');
function remotePoint(e){const r=canvas.getBoundingClientRect();return{x:Math.max(0,Math.min(65535,Math.round((e.clientX-r.left)*65535/Math.max(1,r.width)))),y:Math.max(0,Math.min(65535,Math.round((e.clientY-r.top)*65535/Math.max(1,r.height)))),monitor:Number($('rd-monitor')?$('rd-monitor').value:0)};}
let inputQueue=Promise.resolve(),queuedInputs=0,controlEpoch=0,monitorChanging=false,pendingMove=null,pendingBatch=null,pasteShortcut=false,pasteReceived=false,copyShortcut=false,remoteCopyVersion=0,remoteCopyPreferred=false,remoteCopySynced=false,remoteCopyText=null,lastPointerMove=-50,pointerTimer=null,pointerPoint=null;
function clearRemoteCopy(){remoteCopyVersion++;remoteCopyPreferred=false;remoteCopySynced=false;remoteCopyText=null;copyShortcut=false;}
function cancelPointerMove(){clearTimeout(pointerTimer);pointerTimer=null;pointerPoint=null;}
function queuePointerMove(point){
 pointerPoint=point;if(pointerTimer!==null)return;
 const delay=Math.max(0,50-(performance.now()-lastPointerMove));
 if(delay>0){pointerTimer=setTimeout(flushPointerMove,delay);return;}
 flushPointerMove();
}
function flushPointerMove(){clearTimeout(pointerTimer);pointerTimer=null;const point=pointerPoint;pointerPoint=null;if(point){lastPointerMove=performance.now();sendInput('mouse','move',point,true);}}
async function inputRequest(action,extra){const pending=new AbortController(),deadline=setTimeout(()=>pending.abort(),5000);try{return await request(action,extra,pending.signal);}finally{clearTimeout(deadline);}}
function inputFailure(e,epoch,control){if(epoch!==generation||control!==controlEpoch)return;if(transient(e))retryFrame(epoch);else disconnect(e.message||'Remote input refused',true,e.sessionExpired===true);}
function sendInput(kind,inputAction,extra={},coalesce=false){
 if(!live||!fullControl||recovering||monitorChanging||displayedMonitor!==Number($('rd-monitor').value))return;
 if(pointerPoint&&(kind!=='mouse'||inputAction!=='move'))flushPointerMove();
 const epoch=generation,control=controlEpoch,currentLease=lease,monitor=displayedMonitor;
 if(coalesce&&pendingMove&&pendingMove.epoch===epoch&&pendingMove.control===control&&pendingMove.monitor===monitor){pendingMove.extra=extra;return;}
 if(queuedInputs>=64){retryFrame(epoch);return;}
 const item={kind,inputAction,extra,epoch,control,monitor},batchable=kind==='mouse'||kind==='key';
 pendingMove=coalesce?item:null;queuedInputs++;
 if(batchable&&pendingBatch&&pendingBatch.epoch===epoch&&pendingBatch.control===control&&pendingBatch.monitor===monitor&&pendingBatch.items.length<8){pendingBatch.items.push(item);return;}
 const batch={items:[item],epoch,control,monitor};pendingBatch=batchable?batch:null;
 inputQueue=inputQueue.then(async()=>{
  if(pendingBatch===batch){pendingBatch=null;pendingMove=null;}
  if(live&&fullControl&&!recovering&&epoch===generation&&control===controlEpoch&&currentLease===lease&&displayedMonitor===monitor&&Number($('rd-monitor').value)===monitor){
   const events=batch.items.map(x=>({kind:x.kind,inputAction:x.inputAction,...x.extra}));
   if(events.length===1)await inputRequest('input',{lease:currentLease,...events[0]});
   else await inputRequest('input-batch',{lease:currentLease,events});
  }
 }).catch(e=>inputFailure(e,epoch,control)).finally(()=>{queuedInputs-=batch.items.length;});
}
function queuedClipboard(action,extra={}){
 if(!live||!fullControl||recovering||monitorChanging)throw Error('Desktop control is not available for clipboard transfer.');
 if(queuedInputs>=64)throw Error('Remote input is busy. Try clipboard transfer again.');
 if(pointerPoint)flushPointerMove();
 const epoch=generation,control=controlEpoch,currentLease=lease;pendingMove=null;pendingBatch=null;queuedInputs++;
 const operation=inputQueue.then(()=>{
  if(!live||!fullControl||recovering||epoch!==generation||control!==controlEpoch||currentLease!==lease)throw Error('Desktop control changed before clipboard transfer.');
  return inputRequest('input',{lease:currentLease,kind:'clipboard',inputAction:action,...extra});
 });
 inputQueue=operation.then(()=>{},()=>{}).finally(()=>{queuedInputs--;});
 return operation;
}
function copyRemote(){
 if(!live||!fullControl||recovering||monitorChanging||displayedMonitor!==Number($('rd-monitor').value))return;
 if(queuedInputs>=64){retryFrame(generation);return;}
 if(pointerPoint)flushPointerMove();
 const epoch=generation,control=controlEpoch,currentLease=lease,version=++remoteCopyVersion;
 remoteCopyPreferred=true;remoteCopySynced=false;remoteCopyText=null;pendingMove=null;pendingBatch=null;queuedInputs++;
 inputQueue=inputQueue.then(async()=>{
  if(!live||!fullControl||recovering||epoch!==generation||control!==controlEpoch||currentLease!==lease)return;
  const response=await inputRequest('input',{lease:currentLease,kind:'clipboard',inputAction:'copy'}),data=await response.json();
  if(epoch!==generation||control!==controlEpoch||version!==remoteCopyVersion)return;
  if(typeof data.text!=='string'||data.text.length>32768)throw Error('Remote clipboard text is unavailable or exceeds 32 KiB.');
  remoteCopyText=data.text;
  if(!navigator.clipboard||!navigator.clipboard.writeText)throw Error('Browser clipboard write permission is unavailable.');
  navigator.clipboard.writeText(data.text).then(()=>{
   if(epoch===generation&&control===controlEpoch&&version===remoteCopyVersion){remoteCopySynced=true;clipboardStatus('Remote text copied locally and remotely.');}
  }).catch(()=>{
   if(epoch===generation&&control===controlEpoch&&version===remoteCopyVersion)clipboardStatus('Remote copy succeeded, but browser clipboard permission was denied. Use Copy remote text locally.');
  });
 }).catch(e=>{
  if(epoch!==generation||control!==controlEpoch||version!==remoteCopyVersion)return;
  if(e.sessionExpired){disconnect(e.message,true,true);return;}
  clipboardStatus('Remote copy or clipboard read failed: '+(e.message||'Try Copy remote text locally.'));
 }).finally(()=>{queuedInputs--;});
}
const shortcuts={'win':[91],'win-e':[91,69],'win-d':[91,68],'win-r':[91,82],'win-i':[91,73],'win-tab':[91,9],'alt-tab':[18,9],'ctrl-esc':[17,27],'ctrl-shift-esc':[17,16,27],'ctrl-a':[17,65],'ctrl-c':[17,67],'ctrl-v':[17,86],'ctrl-x':[17,88],'ctrl-z':[17,90]};
const customKeys=[...Array.from('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',c=>[c,c.charCodeAt(0)]),...Array.from({length:12},(_,i)=>['F'+(i+1),112+i]),['Tab',9],['Enter',13],['Esc',27],['Space',32],['Page Up',33],['Page Down',34],['End',35],['Home',36],['Left',37],['Up',38],['Right',39],['Down',40],['Insert',45],['Delete',46]];
$('rd-custom-key').replaceChildren(...customKeys.map(([name,key])=>new Option(name,String(key))));
$('rd-key-combination').onchange=()=>{$('rd-custom-keys').hidden=$('rd-key-combination').value!=='custom';$('rd-keys-error').textContent='';};
$('rd-keys').onclick=()=>{$('rd-keys-error').textContent='';$('rd-keys-dialog').showModal();};
$('rd-keys-send').onclick=()=>{
 let keys=shortcuts[$('rd-key-combination').value];
 if($('rd-key-combination').value==='custom'){
  const key=Number($('rd-custom-key').value);
  if($('rd-key-ctrl').checked&&$('rd-key-alt').checked&&key===46){$('rd-keys-error').textContent='Ctrl + Alt + Del requires secure desktop support, which is not available.';return;}
  keys=[...($('rd-key-win').checked?[91]:[]),...($('rd-key-ctrl').checked?[17]:[]),...($('rd-key-alt').checked?[18]:[]),...($('rd-key-shift').checked?[16]:[]),key];
 }
 if(!keys||!live||!fullControl||recovering||monitorChanging||displayedMonitor!==Number($('rd-monitor').value)){$('rd-keys-error').textContent='Wait for the selected desktop with full control before sending keys.';return;}
 const epoch=generation,currentLease=lease,control=controlEpoch;
 pendingMove=null;pendingBatch=null;inputQueue=inputQueue.then(async()=>{if(live&&fullControl&&!recovering&&epoch===generation&&control===controlEpoch&&currentLease===lease)await inputRequest('release-input',{lease:currentLease});}).catch(e=>inputFailure(e,epoch,control));
 if(keys.length===2&&keys[0]===17&&keys[1]===67){sendInput('key','down',{key:17});copyRemote();sendInput('key','up',{key:17});}
 else{for(const key of keys)sendInput('key','down',{key});for(const key of keys.slice().reverse())sendInput('key','up',{key});}
 $('rd-keys-dialog').close();canvas.focus();state('Sending shortcut to Windows…');
};
canvas.onpointerdown=e=>{if(!fullControl)return;cancelPointerMove();canvas.focus();canvas.setPointerCapture&&canvas.setPointerCapture(e.pointerId);const p=remotePoint(e);sendInput('mouse','move',p);sendInput('mouse','down',{button:e.button===2?'right':e.button===1?'middle':'left'});e.preventDefault();};
canvas.onpointerup=e=>{if(!fullControl)return;cancelPointerMove();const p=remotePoint(e);sendInput('mouse','move',p);sendInput('mouse','up',{button:e.button===2?'right':e.button===1?'middle':'left'});canvas.releasePointerCapture&&canvas.releasePointerCapture(e.pointerId);e.preventDefault();};
canvas.onpointercancel=()=>{if(live&&fullControl)retryFrame(generation);};
canvas.onpointermove=e=>{if(fullControl)queuePointerMove(remotePoint(e));};
canvas.oncontextmenu=e=>{if(fullControl)e.preventDefault();};
canvas.onwheel=e=>{if(!fullControl)return;sendInput('mouse',e.shiftKey?'hwheel':'wheel',{wheel:Math.max(-65536,Math.min(65536,e.deltaY*-((e.deltaMode===1)?40:1)))});e.preventDefault();};
canvas.tabIndex=0;
const vkMap={Backspace:8,Tab:9,Enter:13,Shift:16,Control:17,Alt:18,Pause:19,CapsLock:20,Escape:27,Space:32,' ':32,PageUp:33,PageDown:34,End:35,Home:36,ArrowLeft:37,ArrowUp:38,ArrowRight:39,ArrowDown:40,PrintScreen:44,Insert:45,Delete:46,Meta:91,ContextMenu:93,NumLock:144,ScrollLock:145,F1:112,F2:113,F3:114,F4:115,F5:116,F6:117,F7:118,F8:119,F9:120,F10:121,F11:122,F12:123};
const codeMap={Minus:189,Equal:187,BracketLeft:219,BracketRight:221,Backslash:220,Semicolon:186,Quote:222,Backquote:192,Comma:188,Period:190,Slash:191,IntlBackslash:226,NumpadMultiply:106,NumpadAdd:107,NumpadSubtract:109,NumpadDecimal:110,NumpadDivide:111};
function virtualKey(e){if(vkMap[e.key])return vkMap[e.key];if(codeMap[e.code])return codeMap[e.code];if(/^Key[A-Z]$/.test(e.code))return e.code.charCodeAt(3);if(/^Digit[0-9]$/.test(e.code))return e.code.charCodeAt(5);if(/^Numpad[0-9]$/.test(e.code))return 96+Number(e.code.slice(6));if(!e.code&&/^[a-z0-9]$/i.test(e.key))return e.key.toUpperCase().charCodeAt(0);return 0;}
canvas.onkeydown=e=>{if(!fullControl)return;if(e.ctrlKey&&!e.altKey&&!e.metaKey&&!e.shiftKey&&e.key.toLowerCase()==='c'){if(!e.repeat){copyShortcut=true;copyRemote();}e.preventDefault();return;}if(e.ctrlKey&&!e.altKey&&!e.metaKey&&!e.shiftKey&&e.key.toLowerCase()==='v'){if(e.repeat)e.preventDefault();else{pasteShortcut=true;pasteReceived=false;}return;}const vk=virtualKey(e);if(vk)sendInput('key','down',{key:vk});else if(!e.ctrlKey&&!e.altKey&&!e.metaKey&&Array.from(e.key).length===1)sendInput('key','text',{text:e.key});e.preventDefault();};
canvas.onpaste=e=>{if(!pasteShortcut||!live||!fullControl||recovering)return;pasteReceived=true;e.preventDefault();if(monitorChanging||displayedMonitor!==Number($('rd-monitor').value)){state('Wait for the selected desktop before pasting.');return;}const hasText=e.clipboardData&&Array.from(e.clipboardData.types).includes('text/plain'),text=hasText?e.clipboardData.getData('text/plain'):null;if(!hasText||(remoteCopyPreferred&&(!remoteCopySynced||text===remoteCopyText))){sendInput('key','down',{key:86});sendInput('key','up',{key:86});return;}if(text.length>32768){state('Clipboard payload exceeds 32 KiB.');return;}clearRemoteCopy();sendInput('clipboard','set',{text});sendInput('key','down',{key:86});sendInput('key','up',{key:86});};
canvas.onkeyup=e=>{if(copyShortcut&&e.key.toLowerCase()==='c'){copyShortcut=false;e.preventDefault();return;}if(pasteShortcut&&e.key.toLowerCase()==='v'){pasteShortcut=false;if(!pasteReceived&&live&&!recovering){sendInput('key','down',{key:86});sendInput('key','up',{key:86});state('Pasted remote clipboard. Browser paste is unavailable for local text.');}e.preventDefault();return;}if(!fullControl)return;const vk=virtualKey(e);if(vk)sendInput('key','up',{key:vk});e.preventDefault();};
restore(defaults);loadPrefs(false);listProfiles();matchTask();updateInfo();
updateDesktopChecks();if($('rd-monitor'))$('rd-monitor').onchange=()=>{
 preferredMonitor=$('rd-monitor').value;
 if(live){state('Waiting for selected display…');cancelPointerMove();if(fullControl){const epoch=generation,currentLease=lease;controlEpoch++;const control=controlEpoch;monitorChanging=true;pendingMove=null;pendingBatch=null;inputQueue=inputQueue.then(async()=>{if(live&&fullControl&&!recovering&&epoch===generation&&currentLease===lease)await inputRequest('release-input',{lease:currentLease});}).catch(e=>inputFailure(e,epoch,control)).finally(()=>{if(epoch===generation)monitorChanging=false;});}}
 syncProfile();updateDesktopChecks();updateStreamProfile();
};
document.querySelectorAll('[data-close]').forEach(b=>b.onclick=()=>$(b.dataset.close).close());
$('rd-connect-dialog').addEventListener('close',()=>{if(readinessAttempt){readinessAttempt.abort();readinessAttempt=null;$('rd-check-ready').disabled=false;$('rd-submit').disabled=true;}if(connecting){connecting.abort();connecting=null;}});
$('rd-form').onsubmit=async e=>{e.preventDefault();if(readinessAttempt||connecting||!ready)return;$('rd-submit').disabled=true;$('rd-connect-error').textContent='Connecting…';const attempt=new AbortController();connecting=attempt;const deadline=setTimeout(()=>attempt.abort(),6000);try{const r=await request('connect-managed',{},attempt.signal);const data=await r.json();if(connecting!==attempt||attempt.signal.aborted||document.hidden){if(/^[a-f0-9]{32}$/.test(data.lease))try{await request('disconnect',{lease:data.lease});}catch{}return;}if(!/^[a-f0-9]{32}$/.test(data.lease))throw Error('Invalid desktop lease.');connecting=null;lease=data.lease;failedDecoders.clear();live=true;fullControl=data.control===true;controlEnabled=controlEnabled||fullControl;controlEpoch++;hostInfo={computer:typeof data.computer==='string'?data.computer:'',windows:typeof data.windows==='string'?data.windows:''};generation++;frames=bytes=totalBytes=0;updateInfo();windowStart=performance.now();buttons();$('rd-connect-dialog').close();state('Waiting for first frame…');loading('Connecting…');scheduleHide();startStream();}catch(e){if(connecting===attempt)$('rd-connect-error').textContent=e.name==='AbortError'?'Connection timed out. Check desktop readiness.':e.message;}finally{clearTimeout(deadline);if(connecting===attempt)connecting=null;$('rd-submit').disabled=!ready;}};
// No capture while page is backgrounded; lease also expires server-side if navigation interrupts disconnect.
document.addEventListener('visibilitychange',()=>{if(document.hidden){if(connecting){connecting.abort();connecting=null;}if(live)disconnect('Disconnected when tab was hidden');}});window.addEventListener('pagehide',()=>{if(live)disconnect('Disconnected',false);});
(async()=>{try{const r=await fetch('/ui/session',{credentials:'same-origin',cache:'no-store',redirect:'error'});if(!r.ok)throw Error('Session unavailable.');session=await r.json();$('rd-dev').hidden=location.protocol==='https:';buttons();if(!session.admin||!session.mfaEnabled)state('Administrator MFA is required.');else if(location.protocol!=='https:')state('HTTPS required.');}catch(e){state(e.message);buttons();}})();buttons();checkDecoders();
})();
