/* KRYPTIK detection rules: one searchable library of open rules (SigmaHQ, Microsoft Sentinel) with filters.
   The index (data/rules.json) is built by the pipeline. Only metadata is kept: every row links to the rule on GitHub, where the author is
   credited. Search, filters and counts all run in the browser. Nothing is sent anywhere. */
(function () {
  "use strict";
  var C = window.Charts, esc = C.esc, fmt = C.fmt;
  var LV = { critical: 4, high: 3, medium: 2, low: 1, informational: 0 };
  var FACETS = [
    ["g", "Detection language", 0], ["l", "Level", 0], ["pf", "Platforms", 0], ["ca", "Categories", 0], ["pr", "Products and services", 8],
    ["tc", "MITRE tactics", 0], ["te", "MITRE techniques", 1], ["cv", "CVEs", 1], ["mw", "Malware and tools", 1], ["ac", "Threat actors", 1]
  ];
  var LIB = null, LIBP = null;
  function load() {
    if (LIB) return Promise.resolve(LIB);
    return LIBP || (LIBP = fetch("data/rules.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) { LIB = j; return j; }).catch(function () { LIBP = null; return null; }));
  }


  /* ---------- the rule itself ----------
     Clicking a rule shows its detection logic here instead of sending you to a file: the KQL query for Sentinel, the SPL search for Splunk,
     the rule line for Suricata and the YAML for Sigma. GitHub files are read from raw.githubusercontent.com when you click, nothing is stored. */
  var SUR = null, SURP = null;
  function suricata() {
    if (SUR) return Promise.resolve(SUR);
    return SURP || (SURP = fetch("data/suricata.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) { SUR = j; return j; }).catch(function () { SURP = null; return null; }));
  }
  // Pulls one top level text field (query:, search:) out of a YAML file, block or single line. Pure helper, also used by the tests.
  function field(text, key) {
    var lines = String(text).split("\n"), re = new RegExp("^" + key + ":\\s*([|>][-+]?)?\\s*(.*)$");
    for (var i = 0; i < lines.length; i++) {
      var m = lines[i].replace(/\r$/, "").match(re); if (!m) continue;
      if (!m[1]) return m[2].replace(/^['"]|['"]$/g, "").trim();
      var out = [], j = i + 1;
      for (; j < lines.length; j++) { var l = lines[j].replace(/\r$/, ""); if (l.trim() === "") { out.push(""); continue; } if (!/^\s/.test(l)) break; out.push(l); }
      var ind = Math.min.apply(null, out.filter(Boolean).map(function (l) { return l.match(/^\s*/)[0].length; }));
      return out.map(function (l) { return l.slice(ind); }).join("\n").replace(/\s+$/, "");
    }
    return "";
  }
  function rawUrl(u) { return String(u).replace("https://github.com/", "https://raw.githubusercontent.com/").replace("/blob/", "/"); }
  function body(r) {
    if (r.g[0] === "Suricata") return suricata().then(function (m) { var t = m && m[r.i]; return t ? { label: "Suricata rule", text: t } : null; });
    return fetch(rawUrl(r.u)).then(function (x) { if (!x.ok) throw 0; return x.text(); }).then(function (t) {
      if (r.g[0] === "Microsoft Sentinel") { var q = field(t, "query"); return { label: "KQL query (Microsoft Sentinel)", text: q || t }; }
      if (r.g[0] === "Splunk") { var s = field(t, "search"); return { label: "SPL search (Splunk)", text: s || t }; }
      return { label: "Sigma rule (YAML, Sigma's own format; convert it with sigma-cli for your platform)", text: t };
    }).catch(function () { return null; });
  }
  function toggleRule(btn, R, window_) {
    var art = btn.closest("article"), old = art.querySelector(".rl-code");
    if (old) { old.remove(); btn.setAttribute("aria-expanded", "false"); return; }
    var r = R[+btn.dataset.view], box = document.createElement("div"); box.className = "rl-code"; box.innerHTML = '<p class="muted">Loading the rule…</p>'; art.appendChild(box); btn.setAttribute("aria-expanded", "true");
    body(r).then(function (b) {
      if (!box.isConnected) return;
      if (!b) { box.innerHTML = '<p class="muted">The rule text could not be loaded just now. <a href="' + esc(window.safeUrl(r.u)) + '" target="_blank" rel="noopener noreferrer">Open the original</a>.</p>'; return; }
      box.innerHTML = '<div class="rl-ch"><b>' + esc(b.label) + '</b><span><button type="button" class="btn" data-copy>Copy</button> <a class="btn" href="' + esc(window.safeUrl(r.u)) + '" target="_blank" rel="noopener noreferrer">Original</a></span></div><pre></pre>';
      box.querySelector("pre").textContent = b.text;
      box.querySelector("[data-copy]").onclick = function () { var me = this; (navigator.clipboard ? navigator.clipboard.writeText(b.text) : Promise.reject()).then(function () { me.textContent = "Copied"; setTimeout(function () { me.textContent = "Copy"; }, 1500); }, function () { me.textContent = "Select and copy"; }); };
    });
  }

  function render(ctx) {
    var D = ctx.D, view = ctx.view, arg = ctx.arg || "";
    var tname = {}, ttac = {}, tacname = {};
    (D.techniques || []).forEach(function (t) { tname[t.id] = t.name; ttac[t.id] = t.tactics || []; });
    (D.tactics || []).forEach(function (t) { tacname[t.id] = t.name; });
    view.innerHTML = '<div class="ph"><h1>Detection rules</h1><p id="rl-sub">Loading the rule library…</p></div><div id="rl"></div>';
    load().then(function (lib) {
      var root = view.querySelector("#rl"); if (!root) return;
      if (!lib || !lib.rules) { view.querySelector("#rl-sub").textContent = "The rule library is not available yet. It is rebuilt with each data update."; return; }
      start(lib, root);
    });

    function start(lib, root) {
      var R = lib.rules;
      R.forEach(function (r, ri) {
        if (r._h) return; r._ri = ri;
        var tc = {}; r.te.forEach(function (t) { var base = ttac[t] || ttac[t.split(".")[0]] || []; base.forEach(function (x) { tc[tacname[x] || x] = 1; }); });
        r.tc = Object.keys(tc).sort(); r.l = r.l in LV ? r.l : "medium"; r.pr = r.pr ? [r.pr] : []; r.g = [r.g]; r.pf = [r.pf]; r.ca = [r.ca]; r.lv = [r.l];
        r._h = [r.t, r.d, r.a, r.g[0], r.pf[0], r.ca[0], r.pr.join(" "), r.te.join(" "), r.te.map(function (t) { return tname[t] || ""; }).join(" "), r.cv.join(" "), r.mw.join(" "), r.ac.join(" ")].join(" ").toLowerCase();
      });
      var st = { q: arg, f: { g: {}, l: {}, pf: {}, ca: {}, pr: {}, tc: {}, te: {}, cv: {}, mw: {}, ac: {} }, since: 0, sort: "new", n: 40, more: {}, fq: {} };
      var FIELD = { l: "lv" };
      var counts = R.length;
      view.querySelector("#rl-sub").innerHTML = fmt(counts) + " open rules from " + Object.keys(lib.sources).map(function (k) { return esc(k) + " (" + fmt(lib.sources[k]) + ")"; }).join(", ") + ". Search by a CVE, a malware or tool, a threat actor, an ATT&amp;CK technique or any words.";
      root.innerHTML =
        '<div class="rl-top"><div class="rl-search"><input type="search" id="rl-q" placeholder="Search by CVE, malware, threat actor, technique or words" autocomplete="off" aria-label="Search detection rules">' +
        '<select id="rl-s" aria-label="Sort"><option value="new">Newest first</option><option value="lvl">Highest level first</option><option value="az">A to Z</option></select>' +
        '<button type="button" class="btn rl-ft" id="rl-ft">Filters</button></div>' +
        '<div class="rl-ex muted">Try: ' + ["Mimikatz", "CVE-2021-44228", "APT29", "T1059.001", "ransomware", "Okta"].map(function (x) { return '<button type="button" class="pill" data-ex="' + esc(x) + '">' + esc(x) + "</button>"; }).join(" ") + '</div></div>' +
        '<div class="rl-wrap"><aside class="rl-side card" id="rl-side"></aside><div class="rl-main"><div id="rl-head" class="rl-head"></div><div id="rl-list"></div>' +
        '<p class="muted rl-foot">Rules come from <a href="https://github.com/SigmaHQ/sigma" target="_blank" rel="noopener noreferrer">SigmaHQ</a> (Detection Rule License 1.1), <a href="https://github.com/Azure/Azure-Sentinel" target="_blank" rel="noopener noreferrer">Azure Sentinel</a> (MIT), <a href="https://github.com/splunk/security_content" target="_blank" rel="noopener noreferrer">Splunk security content</a> (Apache 2.0) and <a href="https://rules.emergingthreats.net/" target="_blank" rel="noopener noreferrer">Emerging Threats Open</a> for Suricata (BSD). Each row links to the original, where the author is credited. We keep only the Suricata rules rated Critical or tied to a CVE, and the level of a Splunk rule follows its type (detection, anomaly, hunting). Suricata rows link to the rule file; search it for the sid shown in the description. Malware, tool and actor names are matched from the rule text, so check the rule before you rely on a tag. Sentinel rules carry no update date. Notices for the Suricata rules and other sources are in <a href="https://github.com/areeebs/kryptik/blob/main/NOTICE.md" target="_blank" rel="noopener noreferrer">NOTICE</a>. Index built ' + esc(String(lib.updated).slice(0, 10)) + '. Looking for more? <a href="https://detections.ai" target="_blank" rel="noopener noreferrer">detections.ai</a> is a community library you can browse on its own.</p></div></div>';
      var qEl = root.querySelector("#rl-q"); qEl.value = st.q;

      function cutoff() { if (!st.since) return ""; return new Date(Date.now() - st.since * 864e5).toISOString().slice(0, 10); }
      function fieldOf(k) { return FIELD[k] || k; }
      function ok(r, skip, words, cut) {
        if (words.length) { for (var i = 0; i < words.length; i++) if (r._h.indexOf(words[i]) < 0) return false; }
        if (cut && !(r.m && r.m >= cut)) return false;
        for (var j = 0; j < FACETS.length; j++) {
          var k = FACETS[j][0]; if (k === skip) continue;
          var on = st.f[k], names = Object.keys(on); if (!names.length) continue;
          var vals = r[fieldOf(k)], hit = false;
          for (var x = 0; x < names.length; x++) if (vals.indexOf(names[x]) >= 0) { hit = true; break; }
          if (!hit) return false;
        }
        return true;
      }
      function words() { return st.q.toLowerCase().split(/\s+/).filter(Boolean); }
      function label(k, v) { return k === "te" ? v + " · " + (tname[v] || "") : v; }

      function drawFacet(k, w, cut) {
        var box = root.querySelector("#rl-f-" + k); if (!box) return;
        var def = FACETS.filter(function (f) { return f[0] === k; })[0], cnt = {}, f = fieldOf(k);
        R.forEach(function (r) { if (ok(r, k, w, cut)) r[f].forEach(function (v) { if (v) cnt[v] = (cnt[v] || 0) + 1; }); });
        Object.keys(st.f[k]).forEach(function (v) { if (!(v in cnt)) cnt[v] = 0; });
        var fq = (st.fq[k] || "").toLowerCase(), names = Object.keys(cnt);
        if (fq) names = names.filter(function (v) { return label(k, v).toLowerCase().indexOf(fq) >= 0; });
        names.sort(function (a, b) { var sa = st.f[k][a] ? 1 : 0, sb = st.f[k][b] ? 1 : 0; return sb - sa || (k === "l" ? LV[b] - LV[a] : 0) || cnt[b] - cnt[a] || a.localeCompare(b); });
        var lim = st.more[k] ? 60 : 6, shown = names.slice(0, lim);
        box.innerHTML = shown.map(function (v) {
          return '<label class="rl-opt"><input type="checkbox" data-fk="' + k + '" data-fv="' + esc(v) + '"' + (st.f[k][v] ? " checked" : "") + '><span>' + esc(label(k, v)) + '</span><b>' + fmt(cnt[v]) + "</b></label>";
        }).join("") + (names.length ? "" : '<p class="muted rl-none">Nothing here for this search.</p>') +
          (names.length > 6 ? '<button type="button" class="rl-more" data-more="' + k + '">' + (st.more[k] ? "Show fewer" : "Show " + Math.min(names.length - 6, 54) + " more") + "</button>" : "");
        var h = root.querySelector("#rl-h-" + k); if (h) h.classList.toggle("has", !!Object.keys(st.f[k]).length);
      }
      function drawSide(w, cut) {
        var side = root.querySelector("#rl-side");
        if (!side.firstChild) {
          side.innerHTML = '<div class="rl-sh"><b>Filters</b><button type="button" class="rl-clear" id="rl-clear">Clear all</button></div>' +
            '<div class="rl-sec"><div class="rl-st">Last updated</div><div class="tags">' + [[0, "All time"], [3, "Last 3 days"], [7, "Last week"], [30, "Last month"], [365, "Last year"]].map(function (x) { return '<button type="button" class="pill" data-since="' + x[0] + '">' + x[1] + "</button>"; }).join("") + "</div></div>" +
            FACETS.map(function (f) {
              return '<details class="rl-sec" ' + (f[2] === 1 || f[0] === "pr" ? "" : "open") + '><summary id="rl-h-' + f[0] + '"><span>' + esc(f[1]) + "</span></summary>" + (f[2] === 1 ? '<input type="search" class="rl-fq" data-fq="' + f[0] + '" placeholder="Filter ' + esc(f[1].toLowerCase()) + '…" aria-label="Filter ' + esc(f[1]) + '">' : "") + '<div id="rl-f-' + f[0] + '"></div></details>';
            }).join("");
        }
        side.querySelectorAll("[data-since]").forEach(function (b) { b.classList.toggle("on", +b.dataset.since === st.since); });
        FACETS.forEach(function (f) { drawFacet(f[0], w, cut); });
      }
      function chip(k, v, cls) { return '<button type="button" class="pill ' + (cls || "") + '" data-chip="' + k + '" data-v="' + esc(v) + '">' + esc(label(k, v)) + "</button>"; }
      function ago(d) {
        if (!d) return ""; var n = Math.floor((Date.now() - new Date(d + "T00:00:00Z").getTime()) / 864e5);
        return n <= 0 ? "today" : n === 1 ? "1 day ago" : n < 60 ? n + " days ago" : n < 730 ? Math.round(n / 30) + " months ago" : Math.round(n / 365) + " years ago";
      }
      function draw() {
        var w = words(), cut = cutoff(), list = R.filter(function (r) { return ok(r, "", w, cut); });
        if (st.sort === "lvl") list = list.slice().sort(function (a, b) { return LV[b.l] - LV[a.l] || (b.m || "").localeCompare(a.m || "") || a.t.localeCompare(b.t); });
        else if (st.sort === "az") list = list.slice().sort(function (a, b) { return a.t.localeCompare(b.t); });
        var active = FACETS.reduce(function (n, f) { return n + Object.keys(st.f[f[0]]).length; }, 0) + (st.since ? 1 : 0);
        root.querySelector("#rl-head").innerHTML = "<b>" + fmt(list.length) + "</b> rule" + (list.length === 1 ? "" : "s") + (st.q.trim() ? " for “" + esc(st.q.trim()) + "”" : "") +
          (st.q.trim() ? ' <a class="rl-all" href="#/lookup/' + encodeURIComponent(st.q.trim()) + '">Search news, actors and indicators for this</a>' : "") +
          (active ? '<div class="tags rl-act">' + FACETS.reduce(function (a, f) { return a.concat(Object.keys(st.f[f[0]]).map(function (v) { return '<button type="button" class="pill on" data-chip="' + f[0] + '" data-v="' + esc(v) + '" title="Remove filter">' + esc(label(f[0], v)) + " ×</button>"; })); }, []).join("") + "</div>" : "");
        root.querySelector("#rl-list").innerHTML = list.length ? list.slice(0, st.n).map(function (r) {
          var meta = [esc(r.a), r.m ? "Updated " + esc(ago(r.m)) : "", '<a href="' + esc(window.safeUrl(r.u)) + '" target="_blank" rel="noopener noreferrer">Original source</a>'].filter(Boolean).join(" · ");
          return '<article class="rl-row"><div class="rl-t"><span class="sev ' + esc(r.l) + '">' + esc(r.l) + '</span><button type="button" class="rl-tl" data-view="' + r._ri + '" aria-expanded="false">' + esc(r.t) + "</button></div>" +
            (r.d ? '<p class="rl-d">' + esc(r.d) + "</p>" : "") + '<div class="rl-m muted">' + meta + '</div><div class="tags">' +
            chip("g", r.g[0], "blu") + r.mw.slice(0, 3).map(function (v) { return chip("mw", v, "red"); }).join("") + r.ac.slice(0, 2).map(function (v) { return chip("ac", v, "pnk"); }).join("") +
            r.cv.slice(0, 3).map(function (v) { return chip("cv", v, "yel"); }).join("") + r.te.slice(0, 4).map(function (v) { return chip("te", v); }).join("") + "</div></article>";
        }).join("") + (list.length > st.n ? '<button type="button" class="btn rl-showmore" id="rl-sm">Show 40 more (' + fmt(list.length - st.n) + " left)</button>" : "") :
          '<div class="card"><p>No rule matches.</p><p class="muted">Try fewer words, clear a filter, or search the technique ID such as T1059.</p></div>';
        drawSide(w, cut);
      }

      var timer = 0;
      qEl.oninput = function () { clearTimeout(timer); timer = setTimeout(function () { st.q = qEl.value; st.n = 40; draw(); }, 140); };
      root.querySelector("#rl-s").onchange = function () { st.sort = this.value; st.n = 40; draw(); };
      root.querySelector("#rl-ft").onclick = function () { root.querySelector("#rl-side").classList.toggle("open"); };
      view.onclick = function (e) {
        var b = e.target.closest("button"); if (!b) return;
        if (b.dataset.view !== undefined) { toggleRule(b, R); return; }
        if (b.dataset.ex) { st.q = b.dataset.ex; qEl.value = st.q; st.n = 40; draw(); return; }
        if (b.dataset.since !== undefined) { st.since = +b.dataset.since; st.n = 40; draw(); return; }
        if (b.dataset.more) { st.more[b.dataset.more] = !st.more[b.dataset.more]; draw(); return; }
        if (b.id === "rl-sm") { st.n += 40; draw(); return; }
        if (b.id === "rl-clear") { FACETS.forEach(function (f) { st.f[f[0]] = {}; st.fq[f[0]] = ""; }); st.since = 0; st.q = ""; qEl.value = ""; root.querySelectorAll(".rl-fq").forEach(function (i) { i.value = ""; }); st.n = 40; draw(); return; }
        if (b.dataset.chip) { var k = b.dataset.chip, v = b.dataset.v; if (st.f[k][v]) delete st.f[k][v]; else st.f[k][v] = 1; st.n = 40; draw(); window.scrollTo({ top: 0 }); }
      };
      view.onchange = function (e) {
        var c = e.target; if (!c.dataset || !c.dataset.fk) return;
        if (c.checked) st.f[c.dataset.fk][c.dataset.fv] = 1; else delete st.f[c.dataset.fk][c.dataset.fv];
        st.n = 40; draw();
      };
      view.oninput = function (e) {
        var c = e.target; if (c === qEl) return;
        if (c.dataset && c.dataset.fq) { st.fq[c.dataset.fq] = c.value; drawFacet(c.dataset.fq, words(), cutoff()); }
      };
      draw();
    }
  }
  window.Rules = { render: render, field: field };
})();
