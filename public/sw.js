// Network-first by design. Never cache app pages, auth tokens, API responses or member data.
// Increment on release so the browser detects a new worker.
const VERSION='1.0-v11-analytics.1';
self.addEventListener('install',()=>{});
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));
self.addEventListener('message',event=>{if(event.data?.type==='ACTIVATE_UPDATE')event.waitUntil(self.skipWaiting());});
self.addEventListener('fetch',event=>{
 const r=event.request,u=new URL(r.url);
 if(r.method!=='GET'||u.origin!==self.location.origin||r.mode!=='navigate'||u.pathname.startsWith('/api/'))return;
 event.respondWith(fetch(r).catch(()=>new Response('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Rotaract Club offline</title><body style="background:#0B0720;color:#F2E9FF;font:16px system-ui;padding:2rem"><h1>Connection unavailable</h1><p>Reconnect to use the club workspace. Member records and attendance are not available offline.</p><a style="color:#D1B8FF" href="/">Try again</a></body></html>',{status:503,headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"}})));
});
self.addEventListener('push',event=>event.waitUntil(self.registration.showNotification('Rotaract Club',{body:'You have a club update. Open Notifications to view it.',tag:'rotaract-inbox',icon:'/icons/icon-192.png'})));
self.addEventListener('notificationclick',event=>{event.notification.close();event.waitUntil(clients.openWindow('/#my-notifications'));});
