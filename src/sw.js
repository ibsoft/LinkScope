'use strict';
// Network-only: never cache authenticated content, API responses or credentials.
self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));
const offlinePage=/*OFFLINE_PAGE*/null,styleHash=/*STYLE_HASH*/null;
self.addEventListener('fetch',event=>{
    if(event.request.mode!=='navigate'||event.request.method!=='GET')return;
    event.respondWith(fetch(event.request).catch(()=>new Response(offlinePage,{
        status:503,headers:{
            'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store',
            'Content-Security-Policy':"default-src 'none'; style-src "+styleHash+"; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        }
    })));
});
