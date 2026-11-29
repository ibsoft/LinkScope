(() => {
'use strict';
const $=id=>document.getElementById(id);
let session=null, busy=false, canActivate=false;
const developmentHttp=()=>session?.developmentRemoteHttp===true&&location.protocol==='http:';
const transportAllowed=()=>location.protocol==='https:'||developmentHttp();
const feedback=t=>{$('activation-feedback').textContent=t;};
function licenseState(state){
  const labels={valid:'Verified license',inactive:'Not activated',unconfigured:'Publisher key not configured',invalid:'Invalid or expired license',unverified:'Unable to verify license'};
  const badge=$('activation-state');badge.textContent=labels[state]||'Unknown license state';
  badge.className='health-badge '+(state==='valid'?'ok':state==='invalid'?'fail':state==='inactive'||state==='unconfigured'?'review':'unknown');
}
async function api(path,body){
  const options={credentials:'same-origin',cache:'no-store',redirect:'error'};
  if(body!==undefined){options.method='POST';options.headers={'Content-Type':'application/json','X-CSRF-Token':session.csrf,'X-Request-Nonce':Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('')};options.body=JSON.stringify(body);}
  const res=await fetch(path,options);if(res.status===401){location.assign('/login');throw Error('Sign in again.');}
  const data=await res.json();if(!res.ok)throw Error(data.error||'Request failed.');return data;
}
function render(data){
  licenseState(data.state);
  $('activation-message').textContent=data.message||'No status received.';
  $('activation-machine').value=data.machineId||'';
  $('activation-id').textContent=data.licenseId||'—';$('activation-customer').textContent=data.customer||'—';$('activation-expiry').textContent=data.expiresUtc||'—';
  $('activation-desktop').textContent=data.state==='valid'?(data.remoteDesktop?'Licensed · not available yet':'Not licensed'):'Not verified';
  $('activation-files').textContent=data.state==='valid'?(data.fileManager?'Licensed · read-only pilot':'Not licensed'):'Not verified';
  $('activation-sessions').textContent=data.state==='valid'?String(data.maxConcurrentSessions):'—';
  $('activation-form-heading').textContent=data.state==='valid'?'Renew license':'Activate or renew';
  $('activation-submit').textContent=data.state==='valid'?'Renew license':'Activate license';
  canActivate=data.trustConfigured===true&&!!data.machineId&&transportAllowed()&&session?.admin===true;
  $('activation-submit').disabled=busy||!canActivate;
  $('activation-transport').textContent=developmentHttp()?'DEVELOPMENT ONLY — Local HTTP is enabled. Traffic is not encrypted. Do not expose this listener through a proxy.':'HTTPS is required for activation outside explicit local development.';
  if(!transportAllowed())feedback('Activation is disabled over HTTP. Configure HTTPS or explicitly enable local development HTTP.');
  else if(!data.trustConfigured)feedback('Build LinkScope with your publisher public verification key first.');
}
async function refresh(){try{render(await api('/ui/activation'));document.dispatchEvent(new Event('linkscope:license-changed'));}catch(e){canActivate=false;$('activation-submit').disabled=true;licenseState('unverified');$('activation-message').textContent=e.message;$('activation-id').textContent=$('activation-customer').textContent=$('activation-expiry').textContent=$('activation-sessions').textContent='—';$('activation-desktop').textContent=$('activation-files').textContent='Not verified';feedback(e.message);}}
$('activation-refresh').onclick=()=>{if(!busy)refresh();};
$('activation-copy').onclick=async()=>{const v=$('activation-machine').value;if(!v)return;try{await navigator.clipboard.writeText(v);feedback('Machine ID copied.');}catch(e){$('activation-machine').select();feedback('Select and copy the machine ID manually.');}};
$('activation-form').onsubmit=async e=>{e.preventDefault();if(busy||!canActivate)return;busy=true;$('activation-submit').disabled=true;feedback('Verifying activation…');try{
  const data=await api('/ui/activation',{action:'activate',token:$('activation-token').value.trim(),currentPassword:$('activation-password').value,otp:$('activation-otp').value});render(data);document.dispatchEvent(new Event('linkscope:license-changed'));$('activation-token').value='';feedback('License verified and saved. Read-only File Manager requires an authorized transport, MFA and Remote Management service.');
}catch(e){feedback(e.message);}finally{$('activation-password').value='';$('activation-otp').value='';busy=false;$('activation-submit').disabled=!canActivate;}};
(async()=>{try{session=await api('/ui/session');if(!session.admin)throw Error('Administrator access required.');$('activation-mfa').hidden=!session.mfaEnabled;$('activation-otp').required=!!session.mfaEnabled;await refresh();}catch(e){licenseState('unverified');$('activation-message').textContent=e.message;feedback(e.message);}})();
})();
