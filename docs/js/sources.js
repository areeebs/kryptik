/* KRYPTIK your sources. Switch built-in news sources on or off, add your own RSS or Atom feeds and your own
   indicator lists. Everything is stored in this browser only and fetched by this browser. */
(function () {
  "use strict";
  var G = window, KEY = "kryptik_sources";
  var esc = (G.Charts && G.Charts.esc) || function (s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; }); };
  var P = load(), items = {}, ind = {}, status = {}, onChange = function () { }, timer = 0;

  function load() { var o = {}; try { o = JSON.parse(localStorage.getItem(KEY) || "{}") || {}; } catch (e) { } return { off: o.off || {}, rss: Array.isArray(o.rss) ? o.rss : [], ind: Array.isArray(o.ind) ? o.ind : [] }; }
  function save() { try { localStorage.setItem(KEY, JSON.stringify(P)); } catch (e) { } }
  function uid(s) { var h = 0; for (var i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return Math.abs(h).toString(36); }
  function cleanUrl(u) {
    u = String(u || "").trim();
    if (!/^https:\/\//i.test(u)) return "";
    try { var x = new URL(u); return x.protocol === "https:" ? x.href : ""; } catch (e) { return ""; }
  }
  function hostName(u) { try { return new URL(u).hostname.replace(/^www\./, ""); } catch (e) { return "feed"; } }
  function strip(h) { return String(h || "").replace(/<[^>]+>/g, " ").replace(/&nbsp;|&#160;/g, " ").replace(/\s+/g, " ").trim(); }
  var CVE = /CVE-\d{4}-\d{4,}/gi;

  /* ---------- custom news feeds ---------- */
  function parseXml(txt, src) {
    var d = new DOMParser().parseFromString(txt, "text/xml"); if (d.querySelector("parsererror")) return null;
    return [].slice.call(d.querySelectorAll("item, entry")).slice(0, 20).map(function (n) {
      var l = n.querySelector("link"), href = l ? (l.getAttribute("href") || l.textContent || "").trim() : "";
      var dt = n.querySelector("pubDate, published, updated, date"), when = dt ? new Date(dt.textContent.trim()) : new Date();
      if (isNaN(when)) when = new Date();
      var title = strip((n.querySelector("title") || {}).textContent), desc = strip((n.querySelector("description, summary, content") || {}).textContent).slice(0, 210);
      if (!/^https?:\/\//i.test(href) || !title || when.getTime() > Date.now() + 36e5 || Date.now() - when.getTime() > 30 * 864e5) return null;
      var cves = {}; (title + " " + desc).replace(CVE, function (c) { cves[c.toUpperCase()] = 1; return c; });
      return { id: "c" + uid(href), s: src.id, t: title.slice(0, 200), u: href, d: when.toISOString(), x: desc, c: Object.keys(cves).slice(0, 6), a: [], co: [], "in": [] };
    }).filter(Boolean);
  }
  function fetchText(url, limit) {
    return fetch(url, { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" }).then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.text(); }).then(function (t) { if (t.length > limit) throw new Error("too large"); return t; });
  }
  function pullRss(src) {
    return fetchText(src.url, 8e6).then(function (t) { var l = parseXml(t, src); if (!l) throw new Error("not a feed"); return { items: l, via: "" }; }).catch(function () {
      // Many sites do not allow reading from another site. Fall back to the public rss2json service, and say so.
      return fetch("https://api.rss2json.com/v1/api.json?rss_url=" + encodeURIComponent(src.url), { credentials: "omit", referrerPolicy: "no-referrer" }).then(function (r) { return r.json(); }).then(function (j) {
        if (j.status !== "ok") throw new Error("not a readable feed");
        return { items: (j.items || []).slice(0, 20).map(function (i) {
          var when = new Date((i.pubDate || "").replace(" ", "T") + "Z"); if (isNaN(when)) when = new Date(i.pubDate || Date.now()); if (isNaN(when)) when = new Date();
          var title = strip(i.title), desc = strip(i.description).slice(0, 210), cv = {}; (title + " " + desc).replace(CVE, function (c) { cv[c.toUpperCase()] = 1; return c; });
          if (!/^https?:\/\//i.test(i.link || "") || !title) return null;
          return { id: "c" + uid(i.link), s: src.id, t: title.slice(0, 200), u: i.link, d: when.toISOString(), x: desc, c: Object.keys(cv).slice(0, 6), a: [], co: [], "in": [] };
        }).filter(Boolean), via: "rss2json.com" };
      });
    });
  }
  function refreshRss(one) {
    var list = one ? [one] : P.rss;
    return Promise.all(list.map(function (s) {
      return pullRss(s).then(function (r) { items[s.id] = r.items; status[s.id] = { ok: true, n: r.items.length, via: r.via, at: Date.now() }; }).catch(function (e) { items[s.id] = items[s.id] || []; status[s.id] = { ok: false, err: String(e && e.message || "failed").slice(0, 60), at: Date.now() }; });
    })).then(function () { onChange(); });
  }

  /* ---------- custom indicator lists ---------- */
  var IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
  function pullInd(src) {
    return fetchText(src.url, 25e6).then(function (t) {
      var ips = {}, n = 0, m; IPV4.lastIndex = 0;
      while ((m = IPV4.exec(t)) && n < 300000) { if (!ips[m[0]]) { ips[m[0]] = 1; n++; } }
      var doms = {}, dn = 0; t.split(/\r?\n/).forEach(function (ln) { ln = ln.trim().toLowerCase(); if (/^[a-z0-9][a-z0-9.-]{1,200}\.[a-z]{2,}$/.test(ln) && dn < 300000) { doms[ln] = 1; dn++; } });
      if (!n && !dn) throw new Error("no IP addresses or domains found");
      ind[src.id] = { ips: ips, doms: doms }; status[src.id] = { ok: true, n: n, dn: dn, at: Date.now() };
    }).catch(function (e) { status[src.id] = { ok: false, err: /Failed to fetch|NetworkError|Load failed/i.test(String(e && e.message)) ? "the site does not allow reading it from a browser" : String(e && e.message || "failed").slice(0, 60), at: Date.now() }; });
  }

  /* ---------- hooks used by the rest of the site ---------- */
  function apply(D) {
    if (!D || !D.news) return;
    var src = D.news.sources = D.news.sources || [];
    var base = (D.news.items || []).filter(function (n) { return String(n.s).indexOf("c") !== 0 || !items[n.s]; }).filter(function (n) { return !P.off[n.s]; });
    var extra = []; P.rss.forEach(function (s) {
      var have = src.filter(function (x) { return x.id === s.id; })[0], c = items[s.id] || [];
      if (!have) src.push({ id: s.id, name: s.name, group: "Custom", url: s.url, ok: true, count: c.length });
      else { have.count = c.length; have.name = s.name; }
      if (!P.off[s.id]) extra = extra.concat(c);
    });
    var seen = {}; base.forEach(function (n) { seen[n.id] = 1; });
    extra = extra.filter(function (n) { return !seen[n.id]; });
    D.news.items = base.concat(extra).sort(function (a, b) { return a.d < b.d ? 1 : -1; });
  }
  function enabled(id) { return !P.off[id]; }
  function ipHits(ip) {
    return P.ind.map(function (s) { var e = ind[s.id]; var hit = !!(e && e.ips[ip]); return { f: s.id, name: s.name, kind: "Your list", flag: hit, sev: hit ? "medium" : "", detail: hit ? "Listed in your own indicator list" : "" }; });
  }
  function domainHit(d) { var out = []; P.ind.forEach(function (s) { var e = ind[s.id]; if (e && e.doms[String(d).toLowerCase()]) out.push(s.name); }); return out; }

  /* ---------- the panel on the Sources page ---------- */
  function when(ts) { var s = Math.round((Date.now() - ts) / 1000); return s < 90 ? "just now" : s < 5400 ? Math.round(s / 60) + " min ago" : Math.round(s / 3600) + " h ago"; }
  function sw(on, attr) { return '<button type="button" class="ksw' + (on ? " on" : "") + '" role="switch" aria-checked="' + (on ? "true" : "false") + '" ' + attr + "><i></i></button>"; }
  function panel(D) {
    var built = (D.summary.news_sources || []);
    var rows = built.map(function (f) {
      var q = f.ok && !f.count;
      return '<div class="rule srow"><span class="pill ' + (f.ok && f.count ? "grn" : q ? "yel" : "red") + '">' + (f.ok ? (f.count ? "ok" : "quiet") : "down") + '</span><b>' + esc(f.name) + '</b><small>' + esc(f.group) + " · " + f.count + "</small>" + sw(enabled(f.id), 'data-ks-toggle="' + esc(f.id) + '" aria-label="Show ' + esc(f.name) + '"') + "</div>";
    }).join("");
    var mine = P.rss.map(function (s) {
      var st = status[s.id]; return '<div class="rule srow"><span class="pill ' + (st ? (st.ok ? "grn" : "red") : "yel") + '">' + (st ? (st.ok ? "ok" : "failed") : "loading") + "</span><b>" + esc(s.name) + '</b><small>' + (st ? (st.ok ? st.n + " stories" + (st.via ? " via " + esc(st.via) : "") + " · " + when(st.at) : esc(st.err)) : "") + "</small>" + sw(enabled(s.id), 'data-ks-toggle="' + esc(s.id) + '" aria-label="Show ' + esc(s.name) + '"') + '<button class="btn" type="button" data-ks-del="rss" data-id="' + esc(s.id) + '">Remove</button></div>';
    }).join("") || '<p class="muted">None yet.</p>';
    var minei = P.ind.map(function (s) {
      var st = status[s.id]; return '<div class="rule srow"><span class="pill ' + (st ? (st.ok ? "grn" : "red") : "yel") + '">' + (st ? (st.ok ? "ok" : "failed") : "loading") + "</span><b>" + esc(s.name) + '</b><small>' + (st ? (st.ok ? st.n.toLocaleString() + " IPs" + (st.dn ? ", " + st.dn.toLocaleString() + " domains" : "") + " · " + when(st.at) : esc(st.err)) : "") + '</small><button class="btn" type="button" data-ks-del="ind" data-id="' + esc(s.id) + '">Remove</button></div>';
    }).join("") || '<p class="muted">None yet.</p>';
    return '<div class="grid g2 mt" id="ks-panel"><div class="card"><header><h2>Your news feeds</h2></header><p class="muted">Add any RSS or Atom address. New stories join the Threat feed, Overview and My feed, marked Custom. Stored in this browser only.</p>' +
      '<form class="sub" id="ks-rss" autocomplete="off"><input id="ks-rn" placeholder="Name (optional)" maxlength="40"><input id="ks-ru" placeholder="https://example.com/feed.xml" required><button class="btn pri" type="submit">Add feed</button></form><p class="muted" id="ks-rm"></p>' + mine +
      '<p class="muted" style="margin-top:10px">If a site does not allow other sites to read its feed, KRYPTIK asks the public rss2json.com service to fetch it. Your feed address is then sent to that service, and the list says so.</p></div>' +
      '<div class="card"><header><h2>Your indicator lists</h2></header><p class="muted">Add a plain text list of IP addresses or domains, one per line (for example a raw GitHub file). Lookups of an IP address then show a match. The list is read directly by your browser and never uploaded.</p>' +
      '<form class="sub" id="ks-ind" autocomplete="off"><input id="ks-in" placeholder="Name (optional)" maxlength="40"><input id="ks-iu" placeholder="https://example.com/badips.txt" required><button class="btn pri" type="submit">Add list</button></form><p class="muted" id="ks-im"></p>' + minei + "</div></div>" +
      '<div class="card mt"><header><h2>Switch built-in news sources on or off</h2></header><p class="muted">Hide sources you do not want in your Threat feed. "Quiet" means the source has not posted in the last 14 days. It is not an error.</p>' + rows + "</div>";
  }
  function mount(root, D, rerender) {
    function msg(id, t) { var e = root.querySelector(id); if (e) e.textContent = t; }
    root.addEventListener("click", function (e) {
      var t = e.target.closest("[data-ks-toggle]");
      if (t) { var id = t.getAttribute("data-ks-toggle"); if (P.off[id]) delete P.off[id]; else P.off[id] = 1; save(); onChange(); rerender(); return; }
      var d = e.target.closest("[data-ks-del]");
      if (d) { var k = d.getAttribute("data-ks-del"), i2 = d.getAttribute("data-id"); P[k] = P[k].filter(function (s) { return s.id !== i2; }); delete items[i2]; delete ind[i2]; delete status[i2]; delete P.off[i2]; save(); onChange(); rerender(); }
    });
    root.addEventListener("submit", function (e) {
      var f = e.target; if (f.id === "ks-rss") {
        e.preventDefault(); var u = cleanUrl(root.querySelector("#ks-ru").value); if (!u) return msg("#ks-rm", "Use an address that starts with https://");
        if (P.rss.length >= 20) return msg("#ks-rm", "That is the limit of 20 feeds."); if (P.rss.some(function (s) { return s.url === u; })) return msg("#ks-rm", "That feed is already added.");
        var s = { id: "c" + uid(u), name: (root.querySelector("#ks-rn").value.trim() || hostName(u)).slice(0, 40), url: u }; P.rss.push(s); save(); refreshRss(s).then(rerender); rerender();
      } else if (f.id === "ks-ind") {
        e.preventDefault(); var u2 = cleanUrl(root.querySelector("#ks-iu").value); if (!u2) return msg("#ks-im", "Use an address that starts with https://");
        if (P.ind.length >= 10) return msg("#ks-im", "That is the limit of 10 lists."); if (P.ind.some(function (s) { return s.url === u2; })) return msg("#ks-im", "That list is already added.");
        var s2 = { id: "i" + uid(u2), name: (root.querySelector("#ks-in").value.trim() || hostName(u2)).slice(0, 40), url: u2 }; P.ind.push(s2); save(); pullInd(s2).then(rerender); rerender();
      }
    });
  }
  function start(cb) {
    onChange = cb || onChange;
    P.rss.forEach(function (s) { refreshRss(s); }); P.ind.forEach(function (s) { pullInd(s); });
    clearInterval(timer); timer = setInterval(function () { if (!document.hidden && P.rss.length) refreshRss(); }, 300000);
  }
  G.KSources = { start: start, apply: apply, enabled: enabled, panel: panel, mount: mount, ipHits: ipHits, domainHit: domainHit, prefs: function () { return P; } };
})();
