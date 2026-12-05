// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
// Service worker: makes NovaShield installable and lets the app shell open offline.
// API responses are never cached - security data must always be live.
const CACHE = "novashield-shell-v2";
const SHELL = ["/", "/assets/style.css", "/assets/app.js", "/assets/lib.js", "/assets/logo.svg", "/assets/manifest.json",
  "/assets/icons/icon-192.png"];

self.addEventListener("install", (ev) => {
  ev.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).catch(() => {}));
  self.skipWaiting();
});

self.addEventListener("activate", (ev) => {
  ev.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener("fetch", (ev) => {
  const url = new URL(ev.request.url);
  if (ev.request.method !== "GET" || url.origin !== self.location.origin || url.pathname.startsWith("/api/")
      || url.pathname.startsWith("/act/") || url.pathname === "/status") return;
  // network first (always the newest version after an update), cache as offline fallback
  ev.respondWith(fetch(ev.request).then((res) => {
    if (res.ok && (url.pathname === "/" || url.pathname.startsWith("/assets/"))) {
      const copy = res.clone();
      caches.open(CACHE).then((c) => c.put(ev.request, copy));
    }
    return res;
  }).catch(() => caches.match(ev.request).then((hit) => hit || (ev.request.mode === "navigate" ? caches.match("/") : Response.error()))));
});
