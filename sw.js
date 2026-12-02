// Pulim service worker. The app opens at once from the saved copy, and the newest version is
// fetched in the background for the next opening (stale-while-revalidate). Offline it still opens.
const CACHE = 'pulim-v2';
const SHELL = ['./', './manifest.webmanifest', './img/icon-192.png'];
const LAZY = /\/vendor\/|\/img\//;
self.addEventListener('install', (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).catch(() => {})); self.skipWaiting(); });
self.addEventListener('activate', (e) => { e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', (e) => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== location.origin) return;
  const nav = req.mode === 'navigate', key = nav ? './' : req;
  if (!nav && !LAZY.test(url.pathname) && !url.pathname.endsWith('.webmanifest')) return;
  e.respondWith(caches.open(CACHE).then(async (c) => {
    const hit = await c.match(key);
    const net = fetch(req, nav ? { cache: 'no-cache' } : undefined).then((res) => { if (res.ok) c.put(key, res.clone()); return res; });
    if (hit) { e.waitUntil(net.catch(() => {})); return hit; }
    return net.catch(() => c.match('./'));
  }));
});
