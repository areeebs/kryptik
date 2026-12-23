/* My feed: build your own page of widgets. Saved only in this browser. */
(function () {
  "use strict";
  var C = window.Charts, esc = C.esc, KEY = "kryptik_feed";
  var TYPES = { stories: "Stories", kev: "Newly exploited", vendor: "Vendor or product watch", actor: "Threat actor watch", rss: "Your own RSS or Atom URL", note: "Note" };
  function uid() { return "w" + Math.random().toString(36).slice(2, 8); }
  function safeUrl(u) { return /^https?:\/\//i.test(u) ? u : "#"; }
  function load() { try { var s = JSON.parse(localStorage.getItem(KEY) || "null"); if (s && Array.isArray(s.w)) return s; } catch (e) { } return { w: [{ id: uid(), type: "stories", title: "Top stories", o: { n: 6 } }, { id: uid(), type: "kev", title: "Newly exploited", o: { n: 6 } }] }; }
  function save(s) { try { localStorage.setItem(KEY, JSON.stringify(s)); } catch (e) { } }
  function ago(d) { var m = (Date.now() - Date.parse(d)) / 6e4; return isNaN(m) ? "" : m < 90 ? Math.max(1, Math.round(m)) + " min ago" : m < 2160 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " d ago"; }
  function li(t, u, m) { return '<div class="rule"><b><a href="' + esc(u) + '"' + (/^https?:/.test(u) ? ' target="_blank" rel="noopener noreferrer"' : "") + ">" + esc(t) + '</a></b><span class="muted">' + esc(m || "") + "</span></div>"; }

  /* RSS: read directly when the site allows it, otherwise through rss2json (the URL is sent to that service). */
  function parseXml(txt) {
    var d = new DOMParser().parseFromString(txt, "text/xml"); if (d.querySelector("parsererror")) throw 0;
    var items = [].slice.call(d.querySelectorAll("item, entry")).slice(0, 15).map(function (n) {
      var l = n.querySelector("link"), href = l ? (l.getAttribute("href") || l.textContent) : "";
      var dt = n.querySelector("pubDate, published, updated");
      return { t: (n.querySelector("title") || {}).textContent || "", u: (href || "").trim(), d: dt ? dt.textContent : "" };
    });
    if (!items.length) throw 0; return items;
  }
  function fetchRss(url) {
    return fetch(url).then(function (r) { if (!r.ok) throw 0; return r.text(); }).then(function (t) { return { items: parseXml(t), via: "" }; }).catch(function () {
      return fetch("https://api.rss2json.com/v1/api.json?rss_url=" + encodeURIComponent(url)).then(function (r) { return r.json(); }).then(function (j) {
        if (j.status !== "ok") throw 0; return { items: j.items.slice(0, 15).map(function (i) { return { t: i.title, u: i.link, d: i.pubDate }; }), via: "Read through rss2json.com because this site blocks direct reading." };
      });
    });
  }

  function body(w, ctx, el) {
    var D = ctx.D, news = (D.news && D.news.items) || [], o = w.o || {}, n = Math.max(1, Math.min(20, +o.n || 6));
    if (w.type === "stories") {
      var kw = (o.kw || "").toLowerCase().split(",").map(function (s) { return s.trim(); }).filter(Boolean);
      var l = news.filter(function (s) { var t = (s.t + " " + s.x).toLowerCase(); return (!kw.length || kw.some(function (k) { return t.indexOf(k) >= 0; })) && (!o.co || (s.co || []).indexOf(o.co) >= 0) && (!o["in"] || (s["in"] || []).indexOf(o["in"]) >= 0); });
      el.innerHTML = l.length ? l.slice(0, n).map(function (s) { return li(s.t, s.u, ago(s.d)); }).join("") : '<p class="muted">No matching stories in the last two weeks.</p>';
    } else if (w.type === "kev") {
      var k = D.kev.filter(function (x) { return x.days != null; }).sort(function (a, b) { return a.days - b.days || b.prio - a.prio; }).slice(0, n);
      el.innerHTML = k.map(function (x) { return li(x.id + " " + (x.name || x.product), "#/vulns/" + x.id, x.vendor); }).join("");
    } else if (w.type === "vendor") {
      var q = (o.q || "").toLowerCase().trim();
      var v = q ? D.kev.filter(function (x) { return (x.vendor + " " + x.product + " " + x.name).toLowerCase().indexOf(q) >= 0; }).slice(0, n) : [];
      el.innerHTML = !q ? '<p class="muted">Open settings and type a vendor or product, such as Microsoft or Fortinet.</p>' : v.length ? v.map(function (x) { return li(x.id + " " + (x.name || x.product), "#/vulns/" + x.id, x.added || ""); }).join("") : '<p class="muted">Nothing on the exploited list matches.</p>';
    } else if (w.type === "actor") {
      var a = D.actors.filter(function (x) { return x.id === o.id; })[0];
      if (!a) { el.innerHTML = '<p class="muted">Open settings and pick a threat actor.</p>'; return; }
      var st = news.filter(function (s) { return (s.a || []).indexOf(a.id) >= 0; }).slice(0, n);
      el.innerHTML = '<p><a href="#/actors/' + esc(a.id) + '"><b>' + esc(a.name) + "</b></a> " + esc(a.origin || "") + "</p>" + (st.length ? st.map(function (s) { return li(s.t, s.u, ago(s.d)); }).join("") : '<p class="muted">No stories about this group in the last two weeks.</p>');
    } else if (w.type === "rss") {
      if (!/^https?:\/\//i.test(o.url || "")) { el.innerHTML = '<p class="muted">Open settings and paste a feed address starting with https://</p>'; return; }
      el.innerHTML = '<p class="muted">Loading…</p>';
      fetchRss(o.url).then(function (r) { el.innerHTML = r.items.slice(0, n).map(function (i) { return li(i.t, safeUrl(i.u), ago(i.d)); }).join("") + (r.via ? '<p class="muted" style="margin-top:8px">' + esc(r.via) + "</p>" : ""); }).catch(function () { el.innerHTML = '<p class="muted">That address did not return a readable feed.</p>'; });
    } else if (w.type === "note") {
      el.innerHTML = '<p style="white-space:pre-wrap">' + esc(o.text || "Open settings to write a note.") + "</p>";
    }
  }
  function settings(w, ctx) {
    var o = w.o || {}, f = "";
    function inp(k, label, ph) { return '<label class="muted" style="display:block;margin:8px 0 4px">' + label + '</label><input data-k="' + k + '" value="' + esc(o[k] || "") + '" placeholder="' + esc(ph || "") + '" style="width:100%">'; }
    if (w.type === "stories") {
      var cs = {}, is = {}; ((ctx.D.news || {}).items || []).forEach(function (s) { (s.co || []).forEach(function (x) { cs[x] = 1; }); (s["in"] || []).forEach(function (x) { is[x] = 1; }); });
      function sel(k, label, set) { return '<label class="muted" style="display:block;margin:8px 0 4px">' + label + '</label><select data-k="' + k + '"><option value="">Any</option>' + Object.keys(set).sort().map(function (x) { return "<option" + (o[k] === x ? " selected" : "") + ">" + esc(x) + "</option>"; }).join("") + "</select>"; }
      f = inp("kw", "Keywords, separated by commas", "ransomware, Fortinet") + sel("co", "Country mentioned", cs) + sel("in", "Industry mentioned", is);
    } else if (w.type === "vendor") f = inp("q", "Vendor or product", "Microsoft");
    else if (w.type === "actor") f = '<label class="muted" style="display:block;margin:8px 0 4px">Threat actor</label><select data-k="id"><option value="">Pick one</option>' + ctx.D.actors.slice().sort(function (a, b) { return a.name.localeCompare(b.name); }).map(function (a) { return '<option value="' + esc(a.id) + '"' + (o.id === a.id ? " selected" : "") + ">" + esc(a.name) + "</option>"; }).join("") + "</select>";
    else if (w.type === "rss") f = inp("url", "Feed address", "https://example.com/feed.xml");
    else if (w.type === "note") f = '<label class="muted" style="display:block;margin:8px 0 4px">Note</label><textarea data-k="text" rows="4" style="width:100%">' + esc(o.text || "") + "</textarea>";
    if (w.type !== "note") f += inp("n", "How many items (1 to 20)", "6");
    return '<div class="wset" style="border-top:1px solid var(--line2);margin-top:10px;padding-top:6px">' + inp("title", "Widget title", "") + f + '<button class="btn pri" data-act="apply" type="button" style="margin-top:10px">Apply</button></div>';
  }

  function render(ctx) {
    var S = load(), open = {};
    function draw() {
      ctx.view.innerHTML = '<div class="ph"><h1>My feed</h1><p>Build your own page. Add widgets, point them at what you care about, add your own feed addresses and move them around. It is saved in this browser only.</p></div>' +
        '<div class="filters" style="margin-bottom:14px"><select id="mf-type">' + Object.keys(TYPES).map(function (k) { return '<option value="' + k + '">' + TYPES[k] + "</option>"; }).join("") + '</select><button class="btn pri" data-act="add" type="button">Add widget</button><button class="btn" data-act="export" type="button">Copy setup</button><button class="btn" data-act="import" type="button">Paste setup</button><button class="btn" data-act="reset" type="button">Reset</button></div>' +
        '<div class="grid g2" id="mf-grid">' + S.w.map(function (w) {
          return '<div class="card" data-id="' + w.id + '"><header><h2>' + esc(w.title || TYPES[w.type]) + '</h2><span style="display:flex;gap:6px"><button class="btn" data-act="up" type="button" aria-label="Move up">↑</button><button class="btn" data-act="down" type="button" aria-label="Move down">↓</button><button class="btn" data-act="cfg" type="button">Settings</button><button class="btn" data-act="del" type="button" aria-label="Remove">✕</button></span></header><div class="wb"></div>' + (open[w.id] ? settings(w, ctx) : "") + "</div>";
        }).join("") + "</div>" + (S.w.length ? "" : '<div class="card"><div class="empty">Your page is empty. Pick a widget above and add it.</div></div>');
      [].forEach.call(ctx.view.querySelectorAll("[data-id]"), function (c) { var w = S.w.filter(function (x) { return x.id === c.getAttribute("data-id"); })[0]; body(w, ctx, c.querySelector(".wb")); });
    }
    ctx.view.onclick = function (e) {
      var b = e.target.closest("[data-act]"); if (!b) return; var act = b.getAttribute("data-act"), card = b.closest("[data-id]"), id = card && card.getAttribute("data-id");
      var i = S.w.findIndex(function (x) { return x.id === id; });
      if (act === "add") { var t = document.getElementById("mf-type").value, w = { id: uid(), type: t, title: TYPES[t], o: { n: 6 } }; S.w.push(w); open[w.id] = t !== "kev"; }
      else if (act === "del") S.w.splice(i, 1);
      else if (act === "up" && i > 0) { var x = S.w[i]; S.w[i] = S.w[i - 1]; S.w[i - 1] = x; }
      else if (act === "down" && i >= 0 && i < S.w.length - 1) { var y = S.w[i]; S.w[i] = S.w[i + 1]; S.w[i + 1] = y; }
      else if (act === "cfg") open[id] = !open[id];
      else if (act === "apply") { var w2 = S.w[i], o = w2.o || {}; [].forEach.call(card.querySelectorAll("[data-k]"), function (f) { var k = f.getAttribute("data-k"); if (k === "title") w2.title = f.value.slice(0, 60); else o[k] = f.value.slice(0, 500); }); w2.o = o; open[id] = false; }
      else if (act === "reset") { if (!confirm("Remove all widgets and start again?")) return; try { localStorage.removeItem(KEY); } catch (er) { } S = load(); open = {}; }
      else if (act === "export") { var txt = JSON.stringify(S); (navigator.clipboard && navigator.clipboard.writeText ? navigator.clipboard.writeText(txt) : Promise.reject()).then(function () { b.textContent = "Copied"; }, function () { prompt("Copy your setup", txt); }); return; }
      else if (act === "import") { var p = prompt("Paste a setup you copied from KRYPTIK"); if (!p) return; try { var j = JSON.parse(p); if (!Array.isArray(j.w)) throw 0; S = { w: j.w.filter(function (w) { return TYPES[w.type]; }).map(function (w) { return { id: uid(), type: w.type, title: String(w.title || "").slice(0, 60), o: w.o && typeof w.o === "object" ? w.o : {} }; }) }; } catch (er) { alert("That did not look like a KRYPTIK setup."); return; } }
      save(S); draw();
    };
    draw();
  }
  window.MyFeed = { render: render };
})();
