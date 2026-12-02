// Pulim service worker: lets the app be installed and open without internet.
// Pages always come from the network first, so a new version shows as soon as it is online.
const CACHE = 'pulim-v1';
const SHELL = ['./', './index.html', './manifest.webmanifest', './img/icon-192.png', './vendor/xlsx.full.min.js'];
self.addEventListener('install', (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).catch(() => {})); self.skipWaiting(); });
self.addEventListener('activate', (e) => { e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== location.origin) return;
  e.respondWith(fetch(req).then((res) => {
    if (res.ok && (req.mode === 'navigate' || SHELL.some((p) => req.url.endsWith(p.slice(1))))) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req.mode === 'navigate' ? './' : req, copy)); }
    return res;
  }).catch(() => caches.match(req.mode === 'navigate' ? './' : req).then((r) => r || caches.match('./'))));
});
