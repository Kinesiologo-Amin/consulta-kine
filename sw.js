/* Consulta Kine — service worker: guarda SOLO el código de la app para usarla sin internet.
   Nunca guarda datos de pacientes (esos viven cifrados en IndexedDB) ni respuestas de la nube. */
const CACHE = 'consulta-kine-v17';
const ARCHIVOS = ['./', 'index.html', 'app.js', 'estilos.css', 'manifest.json', 'icono-192.png', 'icono-512.png', 'icono-512-maskable.png', 'apple-touch-icon.png'];
self.addEventListener('install', e => { e.waitUntil(caches.open(CACHE).then(c => c.addAll(ARCHIVOS)).then(() => self.skipWaiting())); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== location.origin) return; // la nube (Supabase) va directo, sin caché
  // Primero la red (para recibir versiones nuevas); si no hay señal en 3 s, la copia guardada.
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    try {
      const resp = await Promise.race([fetch(req), new Promise((_, rej) => setTimeout(() => rej(new Error('lento')), 3000))]);
      if (resp.ok) cache.put(req, resp.clone());
      return resp;
    } catch {
      return (await cache.match(req, { ignoreSearch: true })) || (await cache.match('index.html')) || Response.error();
    }
  })());
});
