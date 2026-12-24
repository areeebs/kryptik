/* Daily free-check counter kept in extension storage (chrome.storage.local). Client side only: anyone can clear
   it, so treat it as a polite limit, not security. See NOTES.md. */
(function (G) {
  "use strict";
  var KEY = "kq_usage";
  function today(d) { d = d || new Date(); return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0"); }
  // store: { get(key) -> Promise<obj>, set(obj) -> Promise }
  function read(store, now) {
    return store.get(KEY).then(function (o) {
      var u = o && o[KEY];
      return u && u.day === today(now) && u.n >= 0 ? u : { day: today(now), n: 0 };
    });
  }
  function status(store, limit, now) { return read(store, now).then(function (u) { return { used: u.n, limit: limit, left: Math.max(0, limit - u.n), blocked: u.n >= limit }; }); }
  // Takes one check if any are left. Resolves to the status after the attempt, with ok=false when over the limit.
  function consume(store, limit, now) {
    return read(store, now).then(function (u) {
      if (u.n >= limit) return { ok: false, used: u.n, limit: limit, left: 0, blocked: true };
      u.n++; var w = {}; w[KEY] = u;
      return store.set(w).then(function () { return { ok: true, used: u.n, limit: limit, left: limit - u.n, blocked: false }; });
    });
  }
  var API = { status: status, consume: consume, today: today, KEY: KEY };
  if (typeof module !== "undefined" && module.exports) module.exports = API; else G.KryptikUsage = API;
})(typeof self !== "undefined" ? self : globalThis);
