// Keeps the verifier's own files, so it opens and verifies synced issuers
// with no network. Logs are fetched by the page, not cached here.
const CACHE = "pqqr-v1";
const FILES = ["./", "index.html", "style.css", "app.js", "wasm_exec.js", "jsQR.js", "pqqr.wasm", "manifest.json"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES)));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))));
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (url.origin !== location.origin || e.request.method !== "GET") return;
  // Network first, so updates arrive; the cache when offline.
  e.respondWith(
    fetch(e.request)
      .then((r) => {
        if (r.ok && FILES.some((f) => url.pathname.endsWith(f.replace("./", "/")))) {
          const copy = r.clone();
          caches.open(CACHE).then((c) => c.put(e.request, copy));
        }
        return r;
      })
      .catch(() => caches.match(e.request))
  );
});
