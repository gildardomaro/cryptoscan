// CryptoGuard AML Scanner Service Worker (Optimización para redes móviles y sin Wi-Fi)
// v3.3 — El HTML se sirve SIEMPRE desde la red (o caché solo si no hay conexión).
// Antes, 'stale-while-revalidate' podía servir un index.html antiguo junto a un
// app.js nuevo, provocando referencias a elementos inexistentes y un reporte que
// nunca se dibujaba (la app "se quedaba procesando" sin dar resultado).
// La base de sanciones OFAC (sanctions-data.js) se precarga para que el screening
// funcione también sin conexión.
const CACHE_NAME = 'cryptoscan-cache-v3.3';
const ASSETS_TO_CACHE = [
  './',
  './index.html',
  './styles.css?v=3.3',
  './app.js?v=3.3',
  './sanctions-data.js?v=3.3'
];

self.addEventListener('install', (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => {
      return cache.addAll(ASSETS_TO_CACHE).catch((err) => {
        console.warn('SW Precache warning:', err);
      });
    })
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))
      ))
      .then(() => self.clients.claim())
      .catch(() => {})
  );
});

self.addEventListener('fetch', (event) => {
  const request = event.request;

  if (request.method !== 'GET') return;

  let url;
  try { url = new URL(request.url); } catch (e) { return; }

  // APIs on-chain y CDNs: SIEMPRE van a la red, nunca se cachean.
  // (Una respuesta corrupta o vacía en caché dejaba la app sin librerías críticas.)
  const bypassHosts = [
    'trongrid.io', 'tronscan', 'blockscout.com', 'blockstream.info',
    'publicnode.com', '1rpc.io', 'solana.com', 'llamarpc.com',
    'binance.org', 'drpc.org', 'ankr.com',
    'cdn.jsdelivr.net', 'cdnjs.cloudflare.com', 'fonts.googleapis.com', 'fonts.gstatic.com'
  ];
  if (bypassHosts.some((host) => url.hostname.includes(host))) return;

  // Documentos HTML: red primero (garantiza markup y JS de la misma versión).
  const isDocument = request.mode === 'navigate' ||
    (request.headers.get('accept') || '').includes('text/html');

  if (isDocument) {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response && response.status === 200) {
            const copy = response.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
          }
          return response;
        })
        .catch(() => caches.match(request).then((cached) => cached || caches.match('./index.html')))
    );
    return;
  }

  // Resto de assets locales: caché primero, revalidando en segundo plano.
  event.respondWith(
    caches.match(request).then((cachedResponse) => {
      const fetchPromise = fetch(request)
        .then((networkResponse) => {
          if (networkResponse && networkResponse.status === 200) {
            const responseToCache = networkResponse.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(request, responseToCache));
          }
          return networkResponse;
        })
        .catch(() => cachedResponse || Response.error());

      return cachedResponse || fetchPromise;
    })
  );
});
