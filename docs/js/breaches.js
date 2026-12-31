/* KRYPTIK breached companies. One entry per publicly reported breach: what happened, the timeline, who, how, what was exposed, what the
   company did, and what other organisations should check. Data: the Have I Been Pwned catalogue (CC BY 4.0), read by the pipeline; the
   who / how / confirmed / response fields are taken from the sentences of that report and each keeps its sentence. Country and industry are
   estimates and are labelled so. Search, filters and counts all run in the browser. */
(function () {
  "use strict";
  var C = window.Charts, esc = C.esc, fmt = C.fmt;
  var STATUS = { confirmed: "Confirmed by the company", claimed: "Claimed, not confirmed in the report", reported: "Reported" };
  var ADVICE = {
    extortion: "Decide in advance who answers an extortion demand, keep offline backups, and watch leak sites for your company name.",
    exploit: "Patch internet-facing software fast and check the CISA exploited list for what you run.",
    saas: "Review the connected apps and API tokens in your CRM and cloud tools, limit where they can be used from, and rotate keys.",
    social: "Make help desks verify callers, use phishing-resistant sign-in, and alert on new device registrations.",
    thirdparty: "List which suppliers hold your data, ask how they would tell you about a breach, and remove access you no longer use.",
    creds: "Turn on multi-factor sign-in, block reused passwords and alert on logins from many addresses.",
    stealer: "Reset passwords and sign out sessions for infected users, because stealers also take login cookies.",
    scrape: "Rate limit your APIs and watch for bulk collection of public profile data.",
    misconfig: "Scan for storage and databases open to the internet and require sign-in everywhere.",
    insider: "Limit who can export data and log bulk exports.",
    ai: "Assume attackers move faster than before: shorten your detection and patch times."
  };
  var FACETS = [["st", "Status", 0], ["yr", "Year of breach", 0], ["co", "Country (estimated)", 1], ["ind", "Industry (estimated)", 0], ["ac", "Threat actor", 1], ["mt", "How it happened", 0], ["cls", "Data exposed", 1], ["sz", "Size", 0]];
  var LIB = null, LIBP = null;
  function load() {
    if (LIB) return Promise.resolve(LIB);
    return LIBP || (LIBP = fetch("data/breaches.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) { LIB = j; return j; }).catch(function () { LIBP = null; return null; }));
  }
  function size(n) { return n >= 1e6 ? "1 million or more" : n >= 1e5 ? "100,000 to 1 million" : "Under 100,000"; }
  function day(d) { return d ? new Date(d + "T00:00:00Z").toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }) : ""; }
  function firstSentence(t) { var m = String(t).match(/^.+?[.!?](?=\s+[A-Z]|$)/); return m ? m[0] : t; }

  /* Breaches added to Have I Been Pwned since the last hourly build are fetched straight from its public catalogue, so the list is
     current when you open the page. They carry the report text only; who, how and the company's response are added by the next build. */
  var RAWP = null, RAWT = 0;
  function plain(h) { var d = new DOMParser().parseFromString(String(h || ""), "text/html"); return (d.body.textContent || "").replace(/\s+/g, " ").trim(); }
  // The public catalogue, asked again when the last answer is older than two minutes, so reopening the page shows new breaches.
  function rawCatalogue(force) {
    if (!force && RAWP && Date.now() - RAWT < 120000) return RAWP;
    RAWT = Date.now();
    return (RAWP = fetch("https://haveibeenpwned.com/api/v3/breaches", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).catch(function () { RAWT = 0; return null; }));
  }
  function live(lib, force) {
    if (!lib || !lib.breaches) return Promise.resolve(lib);
    if (!lib._base) lib._base = lib.breaches.slice();
    return rawCatalogue(force).then(function (raw) {
      if (!raw) return lib;
      var have = {}, fresh = []; lib._base.forEach(function (b) { have[b.id] = 1; });
      raw.forEach(function (b) {
        if (have[b.Name] || b.IsFabricated || b.IsSpamList || b.IsRetired) return;
        fresh.push({ id: b.Name, t: b.Title || b.Name, dom: (b.Domain || "").toLowerCase(), date: b.BreachDate || "", added: (b.AddedDate || "").slice(0, 10), n: b.PwnCount || 0, cls: b.DataClasses || [], ver: !!b.IsVerified, sens: !!b.IsSensitive,
          txt: plain(b.Description), src: [], ac: [], m: [], st: "reported", stm: "", resp: [], co: "", ind: "", news: [], cv: (plain(b.Description).match(/CVE-\d{4}-\d{4,}/g) || []), live: true });
      });
      lib.breaches = fresh.concat(lib._base).sort(function (a, b) { return a.date < b.date ? 1 : a.date > b.date ? -1 : 0; });
      lib.fresh = fresh.length; lib.checked = Date.now(); return lib;
    });
  }

  function render(ctx) {
    var D = ctx.D, view = ctx.view, arg = ctx.arg || "";
    var tname = {}; (D.techniques || []).forEach(function (t) { tname[t.id] = t.name; });
    var actorBy = {}; (D.actors || []).forEach(function (a) { actorBy[a.id] = a; });
    view.innerHTML = '<div class="ph"><h1>Breached companies</h1><p id="bz-sub">Loading the breach reports…</p></div><div id="bz"></div>';
    load().then(function (lib) { return live(lib).catch(function () { return lib; }); }).then(function (lib) {
      var root = view.querySelector("#bz"); if (!root) return;
      if (!lib || !lib.breaches) { view.querySelector("#bz-sub").textContent = "The breach list is not available yet. It is rebuilt with each data update."; return; }
      start(lib, root);
      // While the page stays open, ask again every three minutes and offer the new ones.
      var shown = lib.fresh || 0, timer = setInterval(function () {
        if (!document.body.contains(root)) return clearInterval(timer);
        live(lib, true).then(function (l2) {
          if (!l2 || (l2.fresh || 0) <= shown || !document.body.contains(root)) return;
          var n = l2.fresh - shown, bar = view.querySelector("#bz-new");
          if (!bar) { bar = document.createElement("div"); bar.id = "bz-new"; bar.className = "card"; bar.style.cssText = "margin-bottom:12px;display:flex;gap:12px;align-items:center;justify-content:space-between"; root.parentNode.insertBefore(bar, root); }
          bar.innerHTML = "<span><b>" + n + " new " + (n === 1 ? "breach" : "breaches") + "</b> reported since you opened this page.</span><button class=\"btn pri\" type=\"button\">Show " + (n === 1 ? "it" : "them") + "</button>";
          bar.querySelector("button").onclick = function () { shown = l2.fresh; bar.remove(); start(l2, root); };
        });
      }, window.__bzPoll || 180000);
    });

    function start(lib, root) {
      var R = lib.breaches;
      R.forEach(function (r, i) {
        if (r._h) return; r._i = i;
        r.yr = [r.date ? r.date.slice(0, 4) : "Unknown"]; r.st = [r.st]; r.co = r.co ? [r.co] : ["Not stated"]; r.ind = r.ind ? [r.ind] : ["Not stated"]; r.sz = [size(r.n)];
        r.acn = r.ac.map(function (a) { return a.n; }); r.mt = r.m.map(function (m) { return m.l; });
        r._h = [r.t, r.dom, r.txt, r.acn.join(" "), r.co[0], r.ind[0], r.cls.join(" "), r.cv.join(" ")].join(" ").toLowerCase();
      });
      var FIELD = { ac: "acn", cls: "cls" };
      var st = { q: arg, f: {}, sort: "new", n: 25, more: {}, fq: {} };
      FACETS.forEach(function (f) { st.f[f[0]] = {}; });
      var fresh = lib.fresh || 0, total = R.reduce(function (n, r) { return n + r.n; }, 0), named = R.filter(function (r) { return r.ac.length; }).length;
      view.querySelector("#bz-sub").innerHTML = fmt(R.length) + " publicly reported breaches with " + fmt(total) + " account records exposed in total (one person can appear in many). " + fmt(named) + " name a group behind them." + (fresh ? " " + fmt(fresh) + " added since the last build are marked as not yet analysed." : "") + " Open one to see what happened, the timeline, how it was done and what other organisations should check.";
      root.innerHTML = '<div class="rl-top"><div class="rl-search"><input type="search" id="bz-q" placeholder="Search a company, a group, a country or any words" autocomplete="off" aria-label="Search breaches"><select id="bz-s" aria-label="Sort"><option value="new">Newest breach first</option><option value="big">Most accounts first</option><option value="add">Recently added first</option></select><button type="button" class="btn rl-ft" id="bz-ft">Filters</button></div>' +
        '<div class="rl-ex muted">Try: ' + ["ShinyHunters", "Australia", "Salesforce", "ransomware", "healthcare"].map(function (x) { return '<button type="button" class="pill" data-ex="' + esc(x) + '">' + esc(x) + "</button>"; }).join(" ") + '</div></div>' +
        '<div class="rl-wrap"><aside class="rl-side card" id="bz-side"></aside><div class="rl-main"><div id="bz-head" class="rl-head"></div><div id="bz-list"></div>' +
        '<p class="muted rl-foot">Breach reports from <a href="https://haveibeenpwned.com" target="_blank" rel="noopener noreferrer">Have I Been Pwned</a> (Troy Hunt), licensed CC BY 4.0. The group, method, confirmation and response shown for each breach are read from the sentences of that report and quoted beside the answer. A report that does not say something is shown as not stated, never guessed. Country comes from the website address or the wording and industry from the wording, so treat both as estimates. "Confirmed" means the report says the company confirmed or disclosed it. Index built ' + esc(String(lib.updated).slice(0, 10)) + ".</p></div></div>";
      var qEl = root.querySelector("#bz-q"); qEl.value = st.q;
      function words() { return st.q.toLowerCase().split(/\s+/).filter(Boolean); }
      function fld(k) { return FIELD[k] || k; }
      function ok(r, skip, w) {
        for (var i = 0; i < w.length; i++) if (r._h.indexOf(w[i]) < 0) return false;
        for (var j = 0; j < FACETS.length; j++) {
          var k = FACETS[j][0]; if (k === skip) continue; var names = Object.keys(st.f[k]); if (!names.length) continue;
          var vals = r[fld(k)], hit = false; for (var x = 0; x < names.length; x++) if (vals.indexOf(names[x]) >= 0) { hit = true; break; }
          if (!hit) return false;
        }
        return true;
      }
      function lbl(k, v) { return k === "st" ? STATUS[v] || v : v; }
      function drawFacet(k, w) {
        var box = root.querySelector("#bz-f-" + k), def = FACETS.filter(function (f) { return f[0] === k; })[0], cnt = {}, f = fld(k);
        R.forEach(function (r) { if (ok(r, k, w)) r[f].forEach(function (v) { if (v) cnt[v] = (cnt[v] || 0) + 1; }); });
        Object.keys(st.f[k]).forEach(function (v) { if (!(v in cnt)) cnt[v] = 0; });
        var fq = (st.fq[k] || "").toLowerCase(), names = Object.keys(cnt); if (fq) names = names.filter(function (v) { return v.toLowerCase().indexOf(fq) >= 0; });
        names.sort(function (a, b) { var sa = st.f[k][a] ? 1 : 0, sb = st.f[k][b] ? 1 : 0; if (k === "yr") return sb - sa || (b > a ? 1 : -1); return sb - sa || (a === "Not stated") - (b === "Not stated") || cnt[b] - cnt[a] || a.localeCompare(b); });
        var lim = st.more[k] ? 60 : 6, shown = names.slice(0, lim);
        box.innerHTML = shown.map(function (v) { return '<label class="rl-opt"><input type="checkbox" data-fk="' + k + '" data-fv="' + esc(v) + '"' + (st.f[k][v] ? " checked" : "") + "><span>" + esc(lbl(k, v)) + "</span><b>" + fmt(cnt[v]) + "</b></label>"; }).join("") +
          (names.length ? "" : '<p class="muted rl-none">Nothing here for this search.</p>') + (names.length > 6 ? '<button type="button" class="rl-more" data-more="' + k + '">' + (st.more[k] ? "Show fewer" : "Show " + Math.min(names.length - 6, 54) + " more") + "</button>" : "");
        var h = root.querySelector("#bz-h-" + k); if (h) h.classList.toggle("has", !!Object.keys(st.f[k]).length);
      }
      function drawSide(w) {
        var side = root.querySelector("#bz-side");
        if (!side.firstChild) side.innerHTML = '<div class="rl-sh"><b>Filters</b><button type="button" class="rl-clear" id="bz-clear">Clear all</button></div>' + FACETS.map(function (f) {
          return '<details class="rl-sec"' + (f[0] === "st" || f[0] === "co" || f[0] === "ac" ? " open" : "") + '><summary id="bz-h-' + f[0] + '"><span>' + esc(f[1]) + "</span></summary>" + (f[2] ? '<input type="search" class="rl-fq" data-fq="' + f[0] + '" placeholder="Filter ' + esc(f[1].toLowerCase()) + '…" aria-label="Filter ' + esc(f[1]) + '">' : "") + '<div id="bz-f-' + f[0] + '"></div></details>';
        }).join("");
        FACETS.forEach(function (f) { drawFacet(f[0], w); });
      }
      function badge(r) { return r.live ? '<span class="bz-st claimed">New, not yet analysed</span>' : '<span class="bz-st ' + esc(r.st[0]) + '">' + esc(STATUS[r.st[0]]) + "</span>"; }
      function chip(k, v, cls) { return '<button type="button" class="pill ' + (cls || "") + '" data-chip="' + k + '" data-v="' + esc(v) + '">' + esc(v) + "</button>"; }
      function card(r) {
        return '<article class="rl-row" data-i="' + r._i + '"><div class="rl-t"><button type="button" class="rl-tl" data-open="' + r._i + '" aria-expanded="false">' + esc(r.t) + "</button>" + badge(r) + '</div><p class="rl-d">' + esc(firstSentence(r.txt)) + '</p><div class="rl-m muted">' + [esc(day(r.date)) || "Date not stated", fmt(r.n) + " accounts", r.co[0] !== "Not stated" ? esc(r.co[0]) : "", r.ind[0] !== "Not stated" ? esc(r.ind[0]) : ""].filter(Boolean).join(" · ") + '</div><div class="tags">' +
          r.ac.map(function (a) { return chip("ac", a.n, "red"); }).join("") + r.m.slice(0, 3).map(function (m) { return chip("mt", m.l, "yel"); }).join("") + "</div></article>";
      }
      function detail(r) {
        var ev = [];
        if (r.date) ev.push([r.date, "Breach", "The breach happened or the data was taken."]);
        if (r.added) ev.push([r.added, "Added to Have I Been Pwned", "The data was loaded so people could check their email address."]);
        r.news.forEach(function (n) { ev.push([n.d, "In the news", n.t, n.u]); });
        ev.sort(function (a, b) { return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0; });
        var who = r.ac.length ? r.ac.map(function (a) {
          var g = a.id && actorBy[a.id]; return "<li><b>" + esc(a.n) + "</b>" + (g ? ' · <a href="#/actors/' + esc(a.id) + '">Open the actor profile</a> (' + fmt((g.techniques || []).length) + " ATT&CK techniques)" : " · named in the report, no ATT&CK profile") + "</li>";
        }).join("") : '<li class="muted">The report does not name a group.</li>';
        var how = r.m.length ? r.m.map(function (m) { return "<li><b>" + esc(m.l) + '</b><blockquote>' + esc(m.e) + "</blockquote></li>"; }).join("") : '<li class="muted">The report does not say how it happened.</li>';
        var resp = (r.stm ? '<li><b>' + esc(STATUS[r.st[0]]) + '</b><blockquote>' + esc(r.stm) + "</blockquote></li>" : "") + r.resp.filter(function (s) { return s !== r.stm; }).map(function (s) { return "<li><blockquote>" + esc(s) + "</blockquote></li>"; }).join("");
        if (!resp) resp = '<li class="muted">The report does not say what the company did.</li>';
        var adv = r.m.filter(function (m) { return ADVICE[m.t]; }).map(function (m) { return "<li><b>" + esc(m.l) + ".</b> " + esc(ADVICE[m.t]) + "</li>"; }).join("");
        var tech = ""; r.ac.forEach(function (a) { var g = a.id && actorBy[a.id]; if (g && g.techniques && g.techniques.length) tech += "<li><b>" + esc(a.n) + " is known to use:</b> " + g.techniques.slice(0, 6).map(function (t) { var id = typeof t === "string" ? t : t.id; return '<a href="#/hunts/' + esc(id) + '">' + esc(id) + (tname[id] ? " " + esc(tname[id]) : "") + "</a>"; }).join(", ") + "</li>"; });
        if (r.live) return '<div class="bz-d"><section><h4>What happened</h4><p>' + esc(r.txt) + '</p><p class="muted">Summary by <a href="https://haveibeenpwned.com/PwnedWebsites#' + esc(r.id) + '" target="_blank" rel="noopener noreferrer">Have I Been Pwned</a>, CC BY 4.0.</p></section><section><h4>Timeline</h4><ol class="bz-tl">' + (r.date ? "<li><b>" + esc(day(r.date)) + "</b> Breach</li>" : "") + "<li><b>" + esc(day(r.added)) + "</b> Added to Have I Been Pwned</li></ol></section><section><h4>What was exposed</h4><p>" + fmt(r.n) + " accounts. " + esc(r.cls.join(", ")) + '.</p></section><section><p class="muted">This breach was added to Have I Been Pwned after the last KRYPTIK build, so the group, method and company response are not worked out yet. They appear within the hour.</p></section></div>';
        return '<div class="bz-d"><section><h4>What happened</h4><p>' + esc(r.txt) + '</p><p class="muted">' + (r.src.length ? "Original reports: " + r.src.map(function (u) { return '<a href="' + esc(window.safeUrl(u)) + '" target="_blank" rel="noopener noreferrer">' + esc(u.replace(/^https?:\/\/(www\.)?/, "").split("/")[0]) + "</a>"; }).join(", ") + ". " : "") + 'Summary by <a href="https://haveibeenpwned.com/PwnedWebsites#' + esc(r.id) + '" target="_blank" rel="noopener noreferrer">Have I Been Pwned</a>, CC BY 4.0.</p></section>' +
          '<section><h4>Timeline</h4><ol class="bz-tl">' + ev.map(function (e) { return "<li><b>" + esc(day(e[0])) + "</b> " + esc(e[1]) + ": " + (e[3] ? '<a href="' + esc(window.safeUrl(e[3])) + '" target="_blank" rel="noopener noreferrer">' + esc(e[2]) + "</a>" : esc(e[2])) + "</li>"; }).join("") + "</ol>" + (r.news.length ? "" : '<p class="muted">No story about this company in the news KRYPTIK has collected.</p>') + "</section>" +
          "<section><h4>Who</h4><ul>" + who + "</ul></section><section><h4>How it happened</h4><ul>" + how + "</ul></section>" +
          '<section><h4>What was exposed</h4><p>' + fmt(r.n) + " accounts. " + (r.cls.length ? esc(r.cls.join(", ")) + "." : "The data types are not listed.") + (r.sens ? " This is marked as a sensitive breach, so it is hidden from public search at Have I Been Pwned." : "") + "</p></section>" +
          "<section><h4>What the company did</h4><ul>" + resp + "</ul></section>" +
          "<section><h4>What other organisations should check</h4>" + (adv || tech ? "<ul>" + adv + tech + '</ul><p class="muted">General guidance based on how this happened. It is not a statement about this company.</p>' : '<p class="muted">The report gives too little detail on how it happened to give specific advice.</p>') + (r.cv.length ? '<p>CVEs named: ' + r.cv.map(function (c) { return '<a href="#/lookup/' + esc(c) + '">' + esc(c) + "</a>"; }).join(", ") + "</p>" : "") + "</section></div>";
      }
      function draw() {
        var w = words(), list = R.filter(function (r) { return ok(r, "", w); });
        if (st.sort === "big") list = list.slice().sort(function (a, b) { return b.n - a.n; }); else if (st.sort === "add") list = list.slice().sort(function (a, b) { return a.added < b.added ? 1 : -1; });
        var active = FACETS.reduce(function (n, f) { return n + Object.keys(st.f[f[0]]).length; }, 0);
        root.querySelector("#bz-head").innerHTML = "<b>" + fmt(list.length) + "</b> breach" + (list.length === 1 ? "" : "es") + (st.q.trim() ? " for “" + esc(st.q.trim()) + "”" : "") + (list.length ? " · " + fmt(list.reduce(function (n, r) { return n + r.n; }, 0)) + " accounts" : "") +
          (active ? '<div class="tags rl-act">' + FACETS.reduce(function (a, f) { return a.concat(Object.keys(st.f[f[0]]).map(function (v) { return '<button type="button" class="pill on" data-chip="' + f[0] + '" data-v="' + esc(v) + '" title="Remove filter">' + esc(lbl(f[0], v)) + " ×</button>"; })); }, []).join("") + "</div>" : "");
        root.querySelector("#bz-list").innerHTML = list.length ? list.slice(0, st.n).map(card).join("") + (list.length > st.n ? '<button type="button" class="btn rl-showmore" id="bz-sm">Show 25 more (' + fmt(list.length - st.n) + " left)</button>" : "") : '<div class="card"><p>No breach matches.</p><p class="muted">Try fewer words or clear a filter.</p></div>';
        drawSide(w);
      }
      var timer = 0;
      qEl.oninput = function () { clearTimeout(timer); timer = setTimeout(function () { st.q = qEl.value; st.n = 25; draw(); }, 140); };
      root.querySelector("#bz-s").onchange = function () { st.sort = this.value; st.n = 25; draw(); };
      root.querySelector("#bz-ft").onclick = function () { root.querySelector("#bz-side").classList.toggle("open"); };
      view.onclick = function (e) {
        var b = e.target.closest("button"); if (!b) return;
        if (b.dataset.open !== undefined) { var rr = R[+b.dataset.open]; if (ctx.drawer) { ctx.drawer('<h2>' + esc(rr.t) + '</h2><p>' + badge(rr) + '</p>' + detail(rr)); } else { var art = b.closest("article"), old = art.querySelector(".bz-d"); if (old) { old.remove(); b.setAttribute("aria-expanded", "false"); } else { art.insertAdjacentHTML("beforeend", detail(rr)); b.setAttribute("aria-expanded", "true"); } } return; }
        if (b.dataset.ex) { st.q = b.dataset.ex; qEl.value = st.q; st.n = 25; draw(); return; }
        if (b.dataset.more) { st.more[b.dataset.more] = !st.more[b.dataset.more]; draw(); return; }
        if (b.id === "bz-sm") { st.n += 25; draw(); return; }
        if (b.id === "bz-clear") { FACETS.forEach(function (f) { st.f[f[0]] = {}; st.fq[f[0]] = ""; }); st.q = ""; qEl.value = ""; root.querySelectorAll(".rl-fq").forEach(function (i) { i.value = ""; }); st.n = 25; draw(); return; }
        if (b.dataset.chip) { var k = b.dataset.chip, v = b.dataset.v; if (st.f[k][v]) delete st.f[k][v]; else st.f[k][v] = 1; st.n = 25; draw(); window.scrollTo({ top: 0 }); }
      };
      view.onchange = function (e) { var c = e.target; if (!c.dataset || !c.dataset.fk) return; if (c.checked) st.f[c.dataset.fk][c.dataset.fv] = 1; else delete st.f[c.dataset.fk][c.dataset.fv]; st.n = 25; draw(); };
      view.oninput = function (e) { var c = e.target; if (c.dataset && c.dataset.fq) { st.fq[c.dataset.fq] = c.value; drawFacet(c.dataset.fq, words()); } };
      draw();
    }
  }
  window.Breaches = { render: render };
})();
