// Kinesa Admin: service worker propio, solo para /admin (no toca el de la app de los kines)
// Todo se pide a la red primero (así los íconos y el panel están siempre al día); la copia guardada es solo para cuando no hay internet.
const C = 'kinesa-admin-v2';
const SIN_RED = '<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#102228"><title>Kinesa Admin</title>'
  + '<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#102228;color:#fff;font:16px system-ui,sans-serif;text-align:center;padding:24px}button{margin-top:18px;border:0;border-radius:12px;padding:13px 22px;font:700 16px system-ui;background:#e07a3a;color:#fff}</style></head>'
  + '<body><div><img src="/admin-192.png?v=1" width="88" style="border-radius:20px" alt=""><h1 style="font-size:20px">Sin conexión</h1><p style="opacity:.8">El panel necesita internet para mostrar el consultorio en vivo.</p><button onclick="location.reload()">Reintentar</button></div></body></html>';
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x.startsWith('kinesa-admin-') && x !== C).map(x => caches.delete(x))))); self.clients.claim(); });
self.addEventListener('fetch', e => {
  const r = e.request; if (r.method !== 'GET') return;
  // el panel: siempre de la red (datos privados y en vivo: no se guardan en el celu)
  if (r.mode === 'navigate') { e.respondWith(fetch(r, { cache: 'no-store' }).catch(() => new Response(SIN_RED, { headers: { 'Content-Type': 'text/html; charset=utf-8' } }))); return; }
  const u = new URL(r.url);
  if (u.origin !== location.origin || !/\.(png|svg|js)$/.test(u.pathname)) return;
  e.respondWith(fetch(r, { cache: 'no-cache' }).then(x => { if (x.ok) { const cp = x.clone(); caches.open(C).then(c => c.put(r, cp)); } return x; }).catch(() => caches.match(r)));
});
