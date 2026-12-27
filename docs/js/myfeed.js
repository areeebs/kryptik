/* My feed: a build-it-yourself page. Boards, widgets of any size, drag to rearrange, your own colours,
   your own feeds, links, notes, checklists, countdowns and more. Saved only in this browser. */
(function () {
  "use strict";
  var G = window, C = window.Charts, esc = C.esc, KEY = "kryptik_feed2", OLD = "kryptik_feed";
  var TYPES = {
    pressure: "Threat pressure gauge", spark: "Exploited per month chart", topactors: "Highest risk threat groups", countries: "Countries in the news", industries: "Industries in the news",
    stories: "News and stories", kev: "Newly exploited vulnerabilities", vendor: "Vendor or product watch", actor: "Threat actor watch",
    rss: "Your own RSS or Atom feed", note: "Note (supports **bold**, links and lists)", links: "Link list", checklist: "Checklist",
    stat: "Big number", countdown: "Countdown", clock: "World clock", lookup: "Quick lookup box", embed: "Embed a web page", image: "Image",
    newioc: "New indicators (last 24 hours)", toptech: "Techniques in new exploits", ransom: "Ransomware linked vulnerabilities", feedhealth: "Source health", patch: "Patch Tuesday countdown"
  };
  var COLORS = { "": "None", "#ff2e3f": "Red", "#3f8cff": "Blue", "#f2b230": "Amber", "#34c77b": "Green", "#b46bff": "Purple", "#ff7ab6": "Pink" };
  var WIDTHS = { 3: "Small", 4: "Third", 6: "Half", 8: "Two thirds", 12: "Full width" };
  var METRICS = { kev_total: "Exploited vulnerabilities tracked", kev_week: "Newly exploited this week", ransom: "Used in ransomware", stories24: "Stories in the last day", actors: "Threat actors", iocs: "Scored indicators", crit: "Critical indicators" };
  function uid() { return "w" + Math.random().toString(36).slice(2, 8); }
  function safeUrl(u) { return /^https?:\/\//i.test(String(u || "").trim()) ? String(u).trim() : ""; }
  function def() {
    function W(type, title, w, o, c, h) { return { id: uid(), type: type, title: title, o: o || {}, w: w, c: c || "", h: h || "" }; }
    return { v: 2, boards: [{ id: uid(), name: "KRYPTIK", w: [
      W("stat", "Newly exploited this week", 3, { metric: "kev_week" }, "#ff2e3f"), W("stat", "Stories in the last day", 3, { metric: "stories24" }, "#3f8cff"), W("stat", "Critical indicators", 3, { metric: "crit" }, "#f2b230"), W("stat", "Threat actors tracked", 3, { metric: "actors" }, "#b46bff"),
      W("pressure", "Threat pressure today", 4, {}, "#ff2e3f"), W("stories", "Top stories", 8, { n: 7 }, "", "tall"),
      W("spark", "Exploited per month", 6, {}, "#ff2e3f"), W("topactors", "Highest risk threat groups", 6, { n: 6 }, "#ff7a3d"),
      W("kev", "Newly exploited", 6, { n: 6 }, ""), W("countries", "Countries in the news", 3, { n: 7 }, "#3f8cff"), W("industries", "Industries in the news", 3, { n: 7 }, "#34c77b")
    ] }], cfg: { title: "My feed", accent: "", dense: false } };
  }
  function untouched(s) { return !s.v && s.boards.length === 1 && s.boards[0].w.length <= 2 && s.boards[0].w.every(function (w) { return (w.type === "stories" && w.title === "Top stories") || (w.type === "kev" && w.title === "Newly exploited"); }); }
  function load() { var s = loadRaw(); if (untouched(s)) { s = def(); save(s); } if (!s.cfg) s.cfg = {}; if (!s.boards.some(function (b) { return b.id === s.active; })) s.active = s.boards[0].id; return s; }
  function loadRaw() {
    try { var s = JSON.parse(localStorage.getItem(KEY) || "null"); if (s && Array.isArray(s.boards) && s.boards.length) { s.cfg = s.cfg || {}; s.active = s.boards.some(function (b) { return b.id === s.active; }) ? s.active : s.boards[0].id; return s; }
      var o = JSON.parse(localStorage.getItem(OLD) || "null"); if (o && Array.isArray(o.w)) { var d = def(); d.boards[0].w = o.w.map(function (w) { w.w = w.w || 6; return w; }); return d; } } catch (e) { }
    return def();
  }
  function save(s) { try { localStorage.setItem(KEY, JSON.stringify(s)); } catch (e) { } }
  function ago(d) { var m = (Date.now() - Date.parse(d)) / 6e4; return isNaN(m) ? "" : m < 90 ? Math.max(1, Math.round(m)) + " min ago" : m < 2160 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " d ago"; }
  function li(t, u, m) { return '<div class="rule"><b><a href="' + esc(u) + '"' + (/^https?:/.test(u) ? ' target="_blank" rel="noopener noreferrer"' : "") + ">" + esc(t) + '</a></b><span class="muted">' + esc(m || "") + "</span></div>"; }
  function md(t) {
    var h = esc(t || "");
    h = h.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>').replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");
    var lines = h.split("\n"), out = [], inUl = false;
    lines.forEach(function (l) { if (/^\s*[-*] /.test(l)) { if (!inUl) { out.push("<ul>"); inUl = true; } out.push("<li>" + l.replace(/^\s*[-*] /, "") + "</li>"); } else { if (inUl) { out.push("</ul>"); inUl = false; } out.push(l ? "<p>" + l + "</p>" : ""); } });
    if (inUl) out.push("</ul>"); return out.join("");
  }

  function parseXml(txt) {
    var d = new DOMParser().parseFromString(txt, "text/xml"); if (d.querySelector("parsererror")) throw 0;
    var items = [].slice.call(d.querySelectorAll("item, entry")).slice(0, 20).map(function (n) {
      var l = n.querySelector("link"), href = l ? (l.getAttribute("href") || l.textContent) : "", dt = n.querySelector("pubDate, published, updated");
      return { t: (n.querySelector("title") || {}).textContent || "", u: (href || "").trim(), d: dt ? dt.textContent : "" };
    });
    if (!items.length) throw 0; return items;
  }
  function fetchRss(url) {
    return fetch(url).then(function (r) { if (!r.ok) throw 0; return r.text(); }).then(function (t) { return { items: parseXml(t), via: "" }; }).catch(function () {
      return fetch("https://api.rss2json.com/v1/api.json?rss_url=" + encodeURIComponent(url)).then(function (r) { return r.json(); }).then(function (j) {
        if (j.status !== "ok") throw 0; return { items: j.items.slice(0, 20).map(function (i) { return { t: i.title, u: i.link, d: i.pubDate }; }), via: "Read through rss2json.com because this site blocks direct reading." };
      });
    });
  }

  function body(w, ctx, el, S) {
    var D = ctx.D, news = (D.news && D.news.items) || [], o = w.o || {}, n = Math.max(1, Math.min(30, +o.n || 6));
    switch (w.type) {
      case "stories":
        var kw = (o.kw || "").toLowerCase().split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        var l = news.filter(function (s) { var t = (s.t + " " + s.x).toLowerCase(); return (!kw.length || kw.some(function (k) { return t.indexOf(k) >= 0; })) && (!o.co || (s.co || []).indexOf(o.co) >= 0) && (!o["in"] || (s["in"] || []).indexOf(o["in"]) >= 0); });
        el.innerHTML = l.length ? l.slice(0, n).map(function (s) { return li(s.t, s.u, ago(s.d)); }).join("") : '<p class="muted">No matching stories in the last two weeks.</p>'; break;
      case "kev":
        el.innerHTML = D.kev.filter(function (x) { return x.days != null; }).sort(function (a, b) { return a.days - b.days || b.prio - a.prio; }).slice(0, n).map(function (x) { return li(x.id + " " + (x.name || x.product), "#/vulns/" + x.id, x.vendor); }).join(""); break;
      case "vendor":
        var q = (o.q || "").toLowerCase().trim(), v = q ? D.kev.filter(function (x) { return (x.vendor + " " + x.product + " " + x.name).toLowerCase().indexOf(q) >= 0; }).slice(0, n) : [];
        el.innerHTML = !q ? '<p class="muted">Open settings and type a vendor or product, such as Microsoft or Fortinet.</p>' : v.length ? v.map(function (x) { return li(x.id + " " + (x.name || x.product), "#/vulns/" + x.id, x.added || ""); }).join("") : '<p class="muted">Nothing on the exploited list matches.</p>'; break;
      case "actor":
        var a = D.actors.filter(function (x) { return x.id === o.id; })[0];
        if (!a) { el.innerHTML = '<p class="muted">Open settings and pick a threat actor.</p>'; break; }
        var st = news.filter(function (s) { return (s.a || []).indexOf(a.id) >= 0; }).slice(0, n);
        el.innerHTML = '<p><a href="#/actors/' + esc(a.id) + '"><b>' + esc(a.name) + "</b></a> " + esc(a.origin || "") + "</p>" + (st.length ? st.map(function (s) { return li(s.t, s.u, ago(s.d)); }).join("") : '<p class="muted">No stories about this group in the last two weeks.</p>'); break;
      case "rss":
        if (!safeUrl(o.url)) { el.innerHTML = '<p class="muted">Open settings and paste a feed address starting with https://</p>'; break; }
        el.innerHTML = '<p class="muted">Loading…</p>';
        fetchRss(safeUrl(o.url)).then(function (r) { el.innerHTML = r.items.slice(0, n).map(function (i) { return li(i.t, safeUrl(i.u) || "#", ago(i.d)); }).join("") + (r.via ? '<p class="muted" style="margin-top:8px">' + esc(r.via) + "</p>" : ""); }).catch(function () { el.innerHTML = '<p class="muted">That address did not return a readable feed.</p>'; }); break;
      case "pressure": el.innerHTML = G.Risk.widgets.pressure(D); break;
      case "spark": el.innerHTML = G.Risk.widgets.spark(D); break;
      case "topactors": el.innerHTML = G.Risk.widgets.topactors(D, n); break;
      case "countries": el.innerHTML = G.Risk.widgets.bars(D, "co", n); break;
      case "industries": el.innerHTML = G.Risk.widgets.bars(D, "in", n); break;
      case "newioc": {
        var since = new Date(Date.now() - 864e5).toISOString().slice(0, 10), nl = (D.iocs || []).filter(function (i) { return i.f >= since; }).sort(function (a, b) { return b.s - a.s; }).slice(0, n);
        el.innerHTML = nl.length ? nl.map(function (i) { return '<div class="rule"><span class="sev ' + esc(i.b) + '">' + esc(i.b) + '</span><b class="mono" style="word-break:break-all">' + esc(i.t === "url" ? i.v.replace(/^http/i, "hxxp").replace(/\./g, "[.]") : i.v) + '</b><small>' + esc(i.t) + " · " + i.s + "</small></div>"; }).join("") : '<p class="muted">No indicators first seen in the last 24 hours.</p>'; break;
      }
      case "toptech": {
        var cnt = {}, nm = {}; D.kev.forEach(function (k) { if (k.tech && k.days != null && k.days <= 30) cnt[k.tech] = (cnt[k.tech] || 0) + 1; }); D.techniques.forEach(function (t) { nm[t.id] = t.name; });
        var ks = Object.keys(cnt).sort(function (a, b) { return cnt[b] - cnt[a]; }).slice(0, n), mx = ks.length ? cnt[ks[0]] : 1;
        el.innerHTML = ks.length ? ks.map(function (id) { return '<a class="pk" href="#/hunts/' + esc(id) + '"><span>' + esc(id) + " " + esc(nm[id] || "") + '</span><i><b style="width:' + (cnt[id] / mx * 100) + '%"></b></i><em>' + cnt[id] + "</em></a>"; }).join("") + '<p class="muted" style="margin-top:8px">Counted from vulnerabilities CISA added in the last 30 days.</p>' : '<p class="muted">Nothing added in the last 30 days.</p>'; break;
      }
      case "ransom": {
        var rl = D.kev.filter(function (k) { return k.ransom && k.days != null; }).sort(function (a, b) { return a.days - b.days; }).slice(0, n);
        el.innerHTML = rl.length ? rl.map(function (k) { return li(k.id + " " + (k.name || ""), "#/vulns/" + k.id, k.days + " d ago"); }).join("") : '<p class="muted">None.</p>'; break;
      }
      case "feedhealth": {
        var ns = (D.summary.news_sources || []), fd = D.summary.feeds || [], okN = ns.filter(function (x) { return x.ok && x.count; }).length, qt = ns.filter(function (x) { return x.ok && !x.count; }).length, dn = ns.filter(function (x) { return !x.ok; }).concat(fd.filter(function (x) { return !x.ok; }));
        el.innerHTML = '<div class="det"><div class="big">' + okN + '<small> / ' + ns.length + '</small></div><div><b>news sources reporting</b><div class="muted">' + qt + ' quiet, ' + dn.length + ' down</div></div></div>' + (dn.length ? '<p class="muted">Down: ' + dn.map(function (x) { return esc(x.name); }).join(", ") + "</p>" : '<p class="muted">Indicator feeds: ' + fd.filter(function (x) { return x.ok; }).length + " of " + fd.length + " reporting.</p>"); break;
      }
      case "patch": {
        var nowD = new Date(), pt = null;
        for (var mo = 0; mo < 3 && !pt; mo++) { var d0 = new Date(Date.UTC(nowD.getUTCFullYear(), nowD.getUTCMonth() + mo, 1, 17, 0, 0)); d0.setUTCDate(1 + ((2 - d0.getUTCDay() + 7) % 7) + 7); if (d0 > nowD) pt = d0; }
        var left = Math.max(0, pt - nowD), dd = Math.floor(left / 864e5), hh = Math.floor(left % 864e5 / 36e5);
        el.innerHTML = '<div class="det"><div class="big">' + dd + '<small> days ' + hh + " h</small></div><div><b>until Patch Tuesday</b><div class=\"muted\">" + esc(pt.toUTCString().slice(0, 16)) + ", Microsoft releases fixes around 17:00 UTC</div></div></div>"; break;
      }
      case "note": el.innerHTML = o.text ? md(o.text) : '<p class="muted">Open settings to write a note.</p>'; break;
      case "links":
        var ls = (o.text || "").split("\n").map(function (r) { var p = r.split("|"); return { t: (p[0] || "").trim(), u: safeUrl(p[1]) }; }).filter(function (x) { return x.t && x.u; });
        el.innerHTML = ls.length ? ls.map(function (x) { return li(x.t, x.u, x.u.replace(/^https?:\/\//, "").split("/")[0]); }).join("") : '<p class="muted">Open settings. One link per line, written as Title | https://address</p>'; break;
      case "checklist":
        var ts = (o.text || "").split("\n").map(function (x) { return x.trim(); }).filter(Boolean), dn = o.done || [];
        el.innerHTML = ts.length ? ts.map(function (t, i) { return '<label class="rule" style="cursor:pointer"><span><input type="checkbox" data-chk="' + i + '"' + (dn.indexOf(i) >= 0 ? " checked" : "") + '> <span style="' + (dn.indexOf(i) >= 0 ? "text-decoration:line-through;opacity:.6" : "") + '">' + esc(t) + "</span></span></label>"; }).join("") : '<p class="muted">Open settings and type one task per line.</p>'; break;
      case "stat":
        var val = { kev_total: D.kev.length, kev_week: (D.summary || {}).kev_fresh7 || 0, ransom: D.kev.filter(function (k) { return k.ransom; }).length, stories24: news.filter(function (s) { return Date.now() - Date.parse(s.d) < 864e5; }).length, actors: D.actors.length, iocs: D.iocs.length, crit: D.iocs.filter(function (i) { return i.b === "critical"; }).length }[o.metric || "kev_total"];
        el.innerHTML = '<div class="det"><div class="big">' + C.fmt(val) + '</div></div><p class="muted">' + esc(METRICS[o.metric || "kev_total"]) + "</p>"; break;
      case "countdown":
        var t0 = Date.parse(o.date || ""); if (isNaN(t0)) { el.innerHTML = '<p class="muted">Open settings and pick a date.</p>'; break; }
        var dd = Math.ceil((t0 - Date.now()) / 864e5); el.innerHTML = '<div class="det"><div class="big">' + Math.abs(dd) + '<small> ' + (Math.abs(dd) === 1 ? "day" : "days") + "</small></div></div><p class=\"muted\">" + esc(o.label || "") + " " + (dd >= 0 ? "to go" : "ago") + "</p>"; break;
      case "clock":
        el.innerHTML = '<div class="det"><div class="big" data-clock="' + esc(o.tz || "UTC") + '"></div></div><p class="muted">' + esc(o.label || o.tz || "UTC") + "</p>"; tickClocks(); break;
      case "lookup":
        el.innerHTML = '<form class="sub" data-lk><input placeholder="IP, domain, CVE, actor or any words" required style="flex:1"><button class="btn pri" type="submit">Look up</button></form>'; break;
      case "embed":
        var eu = safeUrl(o.url); el.innerHTML = eu ? '<iframe title="' + esc(w.title || "Embedded page") + '" src="' + esc(eu) + '" sandbox="allow-scripts allow-popups" referrerpolicy="no-referrer" loading="lazy" style="width:100%;height:' + Math.max(160, Math.min(900, +o.h || 360)) + 'px;border:1px solid var(--line2);background:#fff"></iframe><p class="muted" style="margin-top:6px">Some sites refuse to be embedded.</p>' : '<p class="muted">Open settings and paste a page address starting with https://</p>'; break;
      case "image":
        var iu = safeUrl(o.url); el.innerHTML = iu ? '<img alt="' + esc(w.title || "") + '" src="' + esc(iu) + '" referrerpolicy="no-referrer" style="max-width:100%;display:block">' : '<p class="muted">Open settings and paste an image address starting with https://</p>'; break;
    }
  }
  function tickClocks() {
    function upd() { var els = document.querySelectorAll("[data-clock]"); if (!els.length) { clearInterval(tickClocks.t); tickClocks.t = null; return; } [].forEach.call(els, function (e) { try { e.textContent = new Date().toLocaleTimeString([], { timeZone: e.getAttribute("data-clock"), hour: "2-digit", minute: "2-digit", second: "2-digit" }); } catch (x) { e.textContent = "Unknown zone"; } }); }
    upd(); if (!tickClocks.t) tickClocks.t = setInterval(upd, 1000);
  }

  var FIELDS = {
    stories: [["kw", "text", "Keywords, separated by commas"], ["co", "co", "Country mentioned"], ["in", "in", "Industry mentioned"], ["n", "number", "How many items"]],
    kev: [["n", "number", "How many items"]], pressure: [], spark: [], topactors: [["n", "number", "How many groups"]], countries: [["n", "number", "How many"]], industries: [["n", "number", "How many"]], vendor: [["q", "text", "Vendor or product"], ["n", "number", "How many items"]],
    actor: [["id", "actor", "Threat actor"], ["n", "number", "How many items"]], rss: [["url", "text", "Feed address (https://…)"], ["n", "number", "How many items"]],
    note: [["text", "area", "Note"]], links: [["text", "area", "One per line: Title | https://link"]], checklist: [["text", "area", "One task per line"]],
    stat: [["metric", "metric", "What to show"]], countdown: [["date", "date", "Date"], ["label", "text", "What it counts to"]],
    clock: [["tz", "text", "Time zone, such as Asia/Dubai or Australia/Sydney"], ["label", "text", "Label"]], lookup: [],
    embed: [["url", "text", "Page address (https://…)"], ["h", "number", "Height in pixels"]], image: [["url", "text", "Image address (https://…)"]]
  };
  function settings(w, ctx) {
    var o = w.o || {}, news = (ctx.D.news || {}).items || [];
    function lab(t) { return '<label class="muted" style="display:block;margin:10px 0 4px">' + t + "</label>"; }
    var f = lab("Title") + '<input data-k="@title" value="' + esc(w.title || "") + '" style="width:100%">';
    (FIELDS[w.type] || []).forEach(function (r) {
      var k = r[0], kind = r[1], v = o[k] == null ? "" : o[k];
      if (kind === "text" || kind === "number" || kind === "date") f += lab(r[2]) + '<input data-k="' + k + '" type="' + (kind === "text" ? "text" : kind) + '" value="' + esc(v) + '" style="width:100%">';
      else if (kind === "area") f += lab(r[2]) + '<textarea data-k="' + k + '" rows="6" style="width:100%">' + esc(v) + "</textarea>";
      else if (kind === "co" || kind === "in") { var set = {}; news.forEach(function (s) { (s[kind] || []).forEach(function (x) { set[x] = 1; }); }); f += lab(r[2]) + '<select data-k="' + k + '"><option value="">Any</option>' + Object.keys(set).sort().map(function (x) { return "<option" + (v === x ? " selected" : "") + ">" + esc(x) + "</option>"; }).join("") + "</select>"; }
      else if (kind === "actor") f += lab(r[2]) + '<select data-k="id"><option value="">Pick one</option>' + ctx.D.actors.slice().sort(function (a, b) { return a.name.localeCompare(b.name); }).map(function (a) { return '<option value="' + esc(a.id) + '"' + (v === a.id ? " selected" : "") + ">" + esc(a.name) + "</option>"; }).join("") + "</select>";
      else if (kind === "metric") f += lab(r[2]) + '<select data-k="metric">' + Object.keys(METRICS).map(function (m) { return '<option value="' + m + '"' + ((v || "kev_total") === m ? " selected" : "") + ">" + esc(METRICS[m]) + "</option>"; }).join("") + "</select>";
    });
    f += lab("Width") + '<select data-k="@w">' + Object.keys(WIDTHS).map(function (k) { return '<option value="' + k + '"' + (+w.w === +k ? " selected" : "") + ">" + WIDTHS[k] + "</option>"; }).join("") + "</select>" +
      lab("Height") + '<select data-k="@h"><option value="">Fit the content</option><option value="tall"' + (w.h === "tall" ? " selected" : "") + ">Tall</option><option value=\"short\"" + (w.h === "short" ? " selected" : "") + ">Short, scrolls</option></select>" +
      lab("Colour") + '<select data-k="@c">' + Object.keys(COLORS).map(function (k) { return '<option value="' + k + '"' + ((w.c || "") === k ? " selected" : "") + ">" + COLORS[k] + "</option>"; }).join("") + "</select>" +
      '<label style="display:block;margin:12px 0"><input type="checkbox" data-k="@hh"' + (w.hh ? " checked" : "") + "> Hide the title bar</label>";
    return '<div style="border-top:1px solid var(--line2);margin-top:12px;padding-top:2px">' + f + '<div style="display:flex;gap:8px;margin-top:12px"><button class="btn pri" data-act="apply" type="button">Apply</button><button class="btn" data-act="dup" type="button">Duplicate</button></div></div>';
  }

  function render(ctx) {
    var S = load(), open = {}, dragId = null;
    function board() { return S.boards.filter(function (b) { return b.id === S.active; })[0]; }
    function draw() {
      var b = board(), cfg = S.cfg, accent = /^#[0-9a-fA-F]{3,8}$/.test(cfg.accent || "") ? cfg.accent : "";
      ctx.view.innerHTML = '<div class="ph"><h1 contenteditable="false">' + esc(cfg.title || "My feed") + '</h1><p>Build any page you like. Add widgets, size them, colour them, drag them into place and point them at your own sources. Saved in this browser only.</p></div>' +
        '<div class="tags" style="margin-bottom:12px">' + S.boards.map(function (x) { return '<button class="pill' + (x.id === S.active ? " on" : "") + '" data-act="board" data-b="' + esc(x.id) + '" type="button">' + esc(x.name) + "</button>"; }).join("") + '<select id="mf-nb" class="pill" aria-label="Add a board"><option value="">+ Add a board</option><option value="blank">Blank board</option><option value="soc">SOC wall (made for a TV)</option></select><button class="pill tvbtn" data-act="tv" type="button">TV mode</button><button class="pill" data-act="renameboard" type="button">Rename</button>' + (S.boards.length > 1 ? '<button class="pill" data-act="delboard" type="button">Delete board</button>' : "") + "</div>" +
        '<div class="filters" style="margin-bottom:14px"><select id="mf-type">' + Object.keys(TYPES).map(function (k) { return '<option value="' + k + '">' + esc(TYPES[k]) + "</option>"; }).join("") + '</select><button class="btn pri" data-act="add" type="button">Add widget</button><button class="btn" data-act="theme" type="button">Page style</button><button class="btn" data-act="export" type="button">Copy setup</button><button class="btn" data-act="import" type="button">Paste setup</button><button class="btn" data-act="reset" type="button">Reset</button></div>' +
        (open.__theme ? '<div class="card" style="margin-bottom:14px"><header><h2>Page style</h2></header><label class="muted">Page title</label><input data-cfg="title" value="' + esc(cfg.title || "") + '" style="width:100%"><label class="muted" style="display:block;margin-top:10px">Accent colour</label><select data-cfg="accent">' + Object.keys(COLORS).map(function (k) { return '<option value="' + k + '"' + (accent === k ? " selected" : "") + ">" + (k ? COLORS[k] : "KRYPTIK red") + "</option>"; }).join("") + '</select><label style="display:block;margin:12px 0"><input type="checkbox" data-cfg="dense"' + (cfg.dense ? " checked" : "") + '> Compact spacing</label><button class="btn pri" data-act="applytheme" type="button">Apply</button></div>' : "") +
        '<div id="mf-grid" style="display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:' + (cfg.dense ? 10 : 18) + 'px;' + (accent ? "--y:" + esc(accent) + ";" : "") + '">' + b.w.map(function (w) {
          var span = Math.max(3, Math.min(12, +w.w || 6)), ht = w.h === "tall" ? "min-height:420px;" : w.h === "short" ? "max-height:260px;overflow:auto;" : "";
          return '<div class="card mf-w" draggable="false" data-id="' + esc(w.id) + '" style="grid-column:span ' + span + ";" + ht + (w.c && COLORS[w.c] ? "border-top:3px solid " + esc(w.c) + ";" : "") + '">' + (w.hh ? "" : '<header><h2><span class="mf-grip" title="Drag to move" style="cursor:grab;color:var(--mute);margin-right:8px">⋮⋮</span>' + esc(w.title || TYPES[w.type]) + '</h2><span style="display:flex;gap:6px"><button class="btn" data-act="up" type="button" aria-label="Move earlier">←</button><button class="btn" data-act="down" type="button" aria-label="Move later">→</button><button class="btn" data-act="cfg" type="button">Edit</button><button class="btn" data-act="del" type="button" aria-label="Remove">✕</button></span></header>') + '<div class="wb"></div>' + (open[w.id] || w.hh && open[w.id] ? settings(w, ctx) : "") + (w.hh ? '<button class="btn" data-act="cfg" type="button" style="margin-top:8px">Edit</button>' : "") + "</div>";
        }).join("") + "</div>" + (b.w.length ? "" : '<div class="card"><div class="empty">This board is empty. Pick a widget type above and add it.</div></div>') +
        '<style>@media(max-width:900px){#mf-grid>.card{grid-column:span 12!important}}.mf-w.over{outline:2px dashed var(--y)}</style>';
      [].forEach.call(ctx.view.querySelectorAll("[data-id]"), function (c) { var w = b.w.filter(function (x) { return x.id === c.getAttribute("data-id"); })[0]; body(w, ctx, c.querySelector(".wb"), S); });
      if (tv.on) fitTv();
    }
    ctx.view.onclick = function (e) {
      var chk = e.target.closest("[data-chk]");
      if (chk) { var cw = board().w.filter(function (x) { return x.id === chk.closest("[data-id]").getAttribute("data-id"); })[0], idx = +chk.getAttribute("data-chk"); cw.o = cw.o || {}; var dn = cw.o.done || []; var p = dn.indexOf(idx); if (p >= 0) dn.splice(p, 1); else dn.push(idx); cw.o.done = dn; save(S); draw(); return; }
      var bt = e.target.closest("[data-act]"); if (!bt) return; var act = bt.getAttribute("data-act"), card = bt.closest("[data-id]"), id = card && card.getAttribute("data-id"), bd = board(), i = bd.w.findIndex(function (x) { return x.id === id; });
      if (act === "tv") { tvIntro(); return; }
      if (act === "add") { var t = document.getElementById("mf-type").value, w = { id: uid(), type: t, title: TYPES[t].replace(/ \(.*/, ""), o: { n: 6 }, w: t === "stat" || t === "clock" || t === "countdown" || t === "lookup" ? 4 : 6 }; bd.w.push(w); open[w.id] = ["stories", "kev"].indexOf(t) < 0; }
      else if (act === "del") bd.w.splice(i, 1);
      else if (act === "up" && i > 0) { var x = bd.w[i]; bd.w[i] = bd.w[i - 1]; bd.w[i - 1] = x; }
      else if (act === "down" && i >= 0 && i < bd.w.length - 1) { var y = bd.w[i]; bd.w[i] = bd.w[i + 1]; bd.w[i + 1] = y; }
      else if (act === "cfg") open[id] = !open[id];
      else if (act === "dup") { var cp = JSON.parse(JSON.stringify(bd.w[i])); cp.id = uid(); cp.title = (cp.title || "") + " copy"; bd.w.splice(i + 1, 0, cp); }
      else if (act === "apply") { var w2 = bd.w[i]; w2.o = w2.o || {}; [].forEach.call(card.querySelectorAll("[data-k]"), function (f) { var k = f.getAttribute("data-k"), v = f.type === "checkbox" ? f.checked : f.value; if (k === "@title") w2.title = String(v).slice(0, 80); else if (k === "@w") w2.w = +v; else if (k === "@h") w2.h = v; else if (k === "@c") w2.c = v; else if (k === "@hh") w2.hh = v; else w2.o[k] = String(v).slice(0, 4000); }); open[id] = false; }
      else if (act === "board") S.active = bt.getAttribute("data-b");
      else if (act === "newboard") { var nm = prompt("Name the new board"); if (!nm) return; var nb = { id: uid(), name: nm.slice(0, 30), w: [] }; S.boards.push(nb); S.active = nb.id; }
      else if (act === "renameboard") { var rn = prompt("Rename this board", bd.name); if (!rn) return; bd.name = rn.slice(0, 30); }
      else if (act === "delboard") { if (!confirm("Delete the board " + bd.name + " and its widgets?")) return; S.boards = S.boards.filter(function (x) { return x.id !== bd.id; }); S.active = S.boards[0].id; }
      else if (act === "theme") { open.__theme = !open.__theme; }
      else if (act === "applytheme") { [].forEach.call(ctx.view.querySelectorAll("[data-cfg]"), function (f) { S.cfg[f.getAttribute("data-cfg")] = f.type === "checkbox" ? f.checked : f.value.slice(0, 60); }); open.__theme = false; }
      else if (act === "reset") { if (!confirm("Remove everything and start again?")) return; try { localStorage.removeItem(KEY); localStorage.removeItem(OLD); } catch (er) { } S = load(); open = {}; }
      else if (act === "export") { var txt = JSON.stringify(S); (navigator.clipboard && navigator.clipboard.writeText ? navigator.clipboard.writeText(txt) : Promise.reject()).then(function () { bt.textContent = "Copied"; }, function () { prompt("Copy your setup", txt); }); return; }
      else if (act === "import") { var pp = prompt("Paste a setup you copied from KRYPTIK"); if (!pp) return; try { var j = JSON.parse(pp); if (!Array.isArray(j.boards)) throw 0; S = { boards: j.boards.slice(0, 12).map(function (b) { return { id: uid(), name: String(b.name || "Board").slice(0, 30), w: (b.w || []).filter(function (w) { return TYPES[w.type]; }).slice(0, 60).map(function (w) { return { id: uid(), type: w.type, title: String(w.title || "").slice(0, 80), o: w.o && typeof w.o === "object" ? w.o : {}, w: +w.w || 6, h: w.h || "", c: COLORS[w.c || ""] ? w.c || "" : "", hh: !!w.hh }; }) }; }), cfg: (function (c) { c = c && typeof c === "object" ? c : {}; if (!/^#[0-9a-fA-F]{3,8}$/.test(c.accent || "")) delete c.accent; return c; })(j.cfg) }; S.active = S.boards[0].id; } catch (er) { alert("That did not look like a KRYPTIK setup."); return; } }
      save(S); draw();
    };
    ctx.view.onsubmit = function (e) { var f = e.target.closest("[data-lk]"); if (!f) return; e.preventDefault(); var v = f.querySelector("input").value.trim(); if (v) location.hash = "#/lookup/" + encodeURIComponent(v); };
    ctx.view.ondragstart = function (e) { var c = e.target.closest && e.target.closest(".mf-w"); if (!c) return; dragId = c.getAttribute("data-id"); e.dataTransfer.effectAllowed = "move"; try { e.dataTransfer.setData("text/plain", dragId); } catch (x) { } };
    ctx.view.onmousedown = function (e) { var g = e.target.closest(".mf-grip"); if (g) g.closest(".mf-w").setAttribute("draggable", "true"); };
    ctx.view.onmouseup = function () { [].forEach.call(ctx.view.querySelectorAll(".mf-w[draggable=true]"), function (c) { c.setAttribute("draggable", "false"); }); };
    ctx.view.ondragover = function (e) { var c = e.target.closest && e.target.closest(".mf-w"); if (c && dragId) { e.preventDefault(); c.classList.add("over"); } };
    ctx.view.ondragleave = function (e) { var c = e.target.closest && e.target.closest(".mf-w"); if (c) c.classList.remove("over"); };
    ctx.view.ondrop = function (e) {
      var c = e.target.closest && e.target.closest(".mf-w"); if (!c || !dragId) return; e.preventDefault();
      var bd = board(), from = bd.w.findIndex(function (x) { return x.id === dragId; }), to = bd.w.findIndex(function (x) { return x.id === c.getAttribute("data-id"); });
      if (from >= 0 && to >= 0 && from !== to) { var m = bd.w.splice(from, 1)[0]; bd.w.splice(to, 0, m); save(S); } dragId = null; draw();
    };
    /* TV mode: full screen, no menus, boards rotate and the data refreshes. Press Escape to leave. */
    var tv = { on: false, a: 0, b: 0, c: 0 };
    function stopTv() {
      if (!tv.on) return; tv.on = false; clearInterval(tv.a); clearInterval(tv.b); clearInterval(tv.c);
      document.body.classList.remove("tv"); [].forEach.call(document.querySelectorAll("#tv-head,#tv-exit"), function (x) { x.remove(); });
      document.removeEventListener("keydown", tvKey); removeEventListener("hashchange", stopTv); removeEventListener("resize", fitTv); document.documentElement.style.zoom = "";
      if (document.fullscreenElement && document.exitFullscreen) document.exitFullscreen().catch(function () { });
      if (document.getElementById("mf-grid") || ctx.view) draw();
    }
    function tvKey(e) { if (e.key === "Escape") stopTv(); }
    /* Fit the wall to any screen: scale everything by screen height, then stretch the widgets so rows and columns fill it with no gaps. */
    function fitTv() {
      if (!tv.on) return;
      var sc = Math.max(.55, Math.min(3, innerHeight / 1200)); document.documentElement.style.zoom = String(sc);
      var head = document.getElementById("tv-head"), grid = document.getElementById("mf-grid"); if (!grid) return;
      var gh = innerHeight / sc - (head ? head.offsetHeight : 0) - 34, rows = [], cur = [], sum = 0;
      [].slice.call(grid.children).forEach(function (c) {
        var m = /span (\d+)/.exec(c.getAttribute("style") || ""), sp = m ? +m[1] : 6; if (sum + sp > 12) { rows.push(cur); cur = []; sum = 0; } cur.push([c, sp]); sum += sp;
      });
      if (cur.length) rows.push(cur);
      rows.forEach(function (r) { var extra = 12 - r.reduce(function (a, x) { return a + x[1]; }, 0), i = 0; while (extra-- > 0) { r[i % r.length][1]++; i++; } r.forEach(function (x) { x[0].style.gridColumn = "span " + x[1]; }); });
      grid.style.height = Math.max(200, gh) + "px"; grid.style.gridTemplateRows = "repeat(" + rows.length + ", minmax(0, 1fr))"; grid.style.gridAutoRows = "minmax(0, 1fr)";
    }
    function startTv() {
      tv.on = true; document.body.classList.add("tv");
      try { if (document.documentElement.requestFullscreen) document.documentElement.requestFullscreen().catch(function () { }); } catch (e) { }
      var head = document.createElement("div"); head.id = "tv-head"; ctx.view.parentNode.insertBefore(head, ctx.view);
      var ex = document.createElement("button"); ex.id = "tv-exit"; ex.type = "button"; ex.textContent = "Exit TV mode (Esc)"; ex.onclick = stopTv; document.body.appendChild(ex);
      function tick() { var b = board(); head.innerHTML = '<b>KRYPTIK</b><span>' + esc(b ? b.name : "") + '</span><span class="live"><i></i> live</span><em>' + new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) + "</em>"; }
      tick(); tv.a = setInterval(tick, 1000); tv.b = setInterval(draw, 60000);
      if (S.boards.length > 1) tv.c = setInterval(function () { var i = S.boards.findIndex(function (x) { return x.id === S.active; }); S.active = S.boards[(i + 1) % S.boards.length].id; draw(); }, 30000);
      document.addEventListener("keydown", tvKey); addEventListener("hashchange", stopTv); addEventListener("resize", fitTv); draw(); fitTv();
    }
    function tvIntro() {
      var n = S.boards.length, shown = window.Ops && Ops.fx ? Ops.fx(["> entering TV mode", "> " + n + (n === 1 ? " board" : " boards") + " ready", "> data refreshes every minute", "> press Esc to leave"], 1800) : false;
      if (shown) setTimeout(startTv, 950); else startTv();
    }
    ctx.view.onchange = function (e) {
      if (e.target.id !== "mf-nb" || !e.target.value) return;
      var kind = e.target.value; e.target.value = "";
      if (kind === "blank") { var nm = prompt("Name the new board"); if (!nm) return; var b1 = { id: uid(), name: nm.slice(0, 30), w: [] }; S.boards.push(b1); S.active = b1.id; save(S); draw(); }
      else if (kind === "soc") { var have = S.boards.filter(function (x) { return x.name === "SOC wall"; })[0]; if (have) { S.active = have.id; save(S); draw(); } else presetBoard(); }
    };
    function presetBoard() {
      var pw = function (type, title, w, o, c, h) { return { id: uid(), type: type, title: title, o: o || {}, w: w, c: c || "", h: h || "" }; };
      var nb = { id: uid(), name: "SOC wall", w: [pw("stat", "Newly exploited this week", 3, { metric: "kev_week" }, "#ff2e3f"), pw("stat", "Stories in the last day", 3, { metric: "stories24" }, "#3f8cff"), pw("stat", "Critical indicators", 3, { metric: "crit" }, "#f2b230"), pw("patch", "Patch Tuesday", 3, {}, "#34c77b"), pw("pressure", "Threat pressure", 4, {}, "#ff2e3f"), pw("stories", "Top stories", 8, { n: 6 }, ""), pw("kev", "Newly exploited", 4, { n: 6 }, ""), pw("newioc", "New indicators", 4, { n: 6 }, "#f2b230"), pw("toptech", "Techniques in new exploits", 4, { n: 6 }, "#3f8cff"), pw("ransom", "Ransomware linked", 4, { n: 4 }, "#ff7a3d"), pw("topactors", "Highest risk groups", 4, { n: 4 }, ""), pw("feedhealth", "Source health", 4, {}, "")] };
      S.boards.push(nb); S.active = nb.id; save(S); draw();
    }
    draw();
  }
  window.MyFeed = { render: render, md: md };
})();
