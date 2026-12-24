/* "In KRYPTIK intel": what KRYPTIK's own data says about a value. Pure logic; the popup supplies the data files. */
(function (G) {
  "use strict";
  function esc(s) { return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }
  function ipInt(ip) { var p = ip.split(".").map(Number); return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]; }
  function inCidr(ip, c) { var m = c.split("/"), b = +m[1]; if (!/^\d+\.\d+\.\d+\.\d+$/.test(m[0]) || !(b >= 0 && b <= 32)) return false; if (b === 0) return true; var mask = (~((1 << (32 - b)) - 1)) >>> 0; return ((ipInt(ip) & mask) >>> 0) === ((ipInt(m[0]) & mask) >>> 0); }
  function arr(x) { return Array.isArray(x) ? x : []; }
  // r: a check result (type, host, id). D: { actors, news, iocs } (any may be missing).
  function build(r, D) {
    var out = { actors: [], techniques: [], news: [], iocs: [] }, v = r.type === "cve" ? r.id : r.host;
    if (!v) return out;
    if (D.actors && r.type === "cve") {
      var tc = {};
      D.actors.forEach(function (a) { if (arr(a.cves).indexOf(r.id) >= 0) { out.actors.push({ id: a.id, name: a.name, origin: a.origin || "" }); arr(a.techniques).forEach(function (t) { tc[t] = (tc[t] || 0) + 1; }); } });
      out.techniques = Object.keys(tc).sort(function (a, b) { return tc[b] - tc[a]; }).slice(0, 6);
    }
    if (D.news) {
      var re = new RegExp("(^|[^a-z0-9.-])" + esc(v) + "($|[^a-z0-9-])", "i");
      D.news.forEach(function (n) { if (out.news.length < 3 && re.test((n.t || "") + " " + (n.x || ""))) out.news.push({ t: n.t, u: n.u, d: (n.d || "").slice(0, 10), s: n.s }); });
    }
    if (D.iocs && (r.type === "ip" || r.type === "url" || r.type === "domain" || r.type === "email")) {
      var ip = r.ip || (r.ips && r.ips[0]) || "";
      D.iocs.forEach(function (i) {
        if (out.iocs.length >= 3) return;
        var hit = false;
        if (i.t === "ip") hit = (r.type === "ip" && i.v === r.host) || (r.type !== "ip" && false);
        else if (i.t === "cidr") hit = r.type === "ip" && /^\d+\.\d+\.\d+\.\d+$/.test(r.host) && inCidr(r.host, i.v);
        else if (i.t === "url") { try { hit = new URL(i.v).hostname === r.host; } catch (e) { } }
        if (hit) out.iocs.push({ v: i.v, t: i.t, score: i.s, band: i.b, src: arr(i.src), last: i.l, status: i.st });
      });
    }
    return out;
  }
  var API = { build: build };
  if (typeof module !== "undefined" && module.exports) module.exports = API; else G.KryptikContext = API;
})(typeof self !== "undefined" ? self : globalThis);
