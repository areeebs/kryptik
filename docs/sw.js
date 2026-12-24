/* KRYPTIK service worker. It only exists so browsers offer "Install app". It caches nothing, so you always get the newest files. */
self.addEventListener("install", function () { self.skipWaiting(); });
self.addEventListener("activate", function (e) { e.waitUntil(self.clients.claim()); });
self.addEventListener("fetch", function () { });
