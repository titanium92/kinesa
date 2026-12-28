const C='kinesa-v106',F=['inicio','index.html','manifest.json','icon-192.png','icon-512.png','logo.png','icon-mask.png','img/iconos.svg'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(C).then(c=>c.addAll(F)));self.skipWaiting()});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x)))));self.clients.claim()});
self.addEventListener('fetch',e=>{if(e.request.method!=='GET')return;const pa=new URL(e.request.url).pathname;if(pa==='/admin'||pa.startsWith('/admin/')||pa.startsWith('/admin.php')||pa.startsWith('/admin-')||pa==='/sw-admin.js'||pa==='/manifest-admin.json')return;   // el panel tiene su propia app
e.respondWith(fetch(e.request).then(r=>{const cp=r.clone();caches.open(C).then(c=>c.put(e.request,cp));return r}).catch(()=>caches.match(e.request)))});
self.addEventListener('push',e=>{let d={};try{d=e.data?e.data.json():{}}catch(_){d={titulo:'Kinesa',texto:e.data?e.data.text():''}}
 e.waitUntil(self.registration.showNotification(d.titulo||'Kinesa',{body:d.texto||'',icon:'icon-192.png',badge:'icon-192.png',tag:d.tag||undefined,renotify:true,requireInteraction:true,vibrate:[400,150,400,150,600],data:{url:new URL(d.url||'inicio',self.registration.scope).href}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();const url=(e.notification.data&&e.notification.data.url)||self.registration.scope;
 e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(l=>{for(const c of l)if(c.url.startsWith(self.registration.scope)&&'focus'in c)return c.focus();return self.clients.openWindow(url)}))});
