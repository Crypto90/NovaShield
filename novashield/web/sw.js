// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
// Service worker: makes NovaShield installable and lets the app shell open offline.
// API responses are never cached - security data must always be live.
const CACHE = "novashield-shell-v7";
const SHELL = ["/", "/assets/style.css", "/assets/app.js", "/assets/lib.js", "/assets/logo.svg", "/assets/manifest.json",
  "/assets/icons/icon-192.png"];

self.addEventListener("install", (ev) => {
  ev.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL.map((u) => new Request(u, { cache: "no-cache" })))).catch(() => {}));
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
  // network first, cache as offline fallback; no-cache: the server is asked about files the browser still has, so an
  // update shows at once
  ev.respondWith(fetch(ev.request, { cache: "no-cache" }).then((res) => {
    if (res.ok && (url.pathname === "/" || url.pathname.startsWith("/assets/"))) {
      const copy = res.clone();
      caches.open(CACHE).then((c) => c.put(ev.request, copy));
    }
    return res;
  }).catch(() => caches.match(ev.request).then((hit) => hit || (ev.request.mode === "navigate" ? caches.match("/") : Response.error()))));
});
