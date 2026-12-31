/* Outages: live service status read straight from each provider's own public feed, with the real incident timeline. */
(function () {
  "use strict";
  var G = window, SP = "sp";
  var TOP = [
    { id: "openai", name: "OpenAI", g: "AI", k: SP, base: "https://status.openai.com" },
    { id: "anthropic", name: "Anthropic", g: "AI", k: SP, base: "https://status.claude.com" },
    { id: "azure", name: "Microsoft Azure", g: "Cloud", k: "snap" },
    { id: "gcp", name: "Google Cloud", g: "Cloud", k: "gcp", url: "https://status.cloud.google.com/incidents.json", page: "https://status.cloud.google.com" },
    { id: "gws", name: "Google Workspace", g: "Productivity", k: "gcp", url: "https://www.google.com/appsstatus/dashboard/incidents.json", page: "https://www.google.com/appsstatus/dashboard/" },
    { id: "aws", name: "Amazon Web Services", g: "Cloud", k: "aws", url: "https://status.aws.amazon.com/rss/all.rss", page: "https://health.aws.amazon.com/health/status" },
    { id: "cloudflare", name: "Cloudflare", g: "Network", k: "snap" },
    { id: "github", name: "GitHub", g: "Developer", k: SP, base: "https://www.githubstatus.com" }
  ];
  var MORE = [
    { id: "discord", name: "Discord", g: "Communication", k: SP, base: "https://discordstatus.com" },
    { id: "atlassian", name: "Atlassian", g: "Productivity", k: SP, base: "https://status.atlassian.com" },
    { id: "twilio", name: "Twilio", g: "Communication", k: SP, base: "https://status.twilio.com" },
    { id: "digitalocean", name: "DigitalOcean", g: "Cloud", k: SP, base: "https://status.digitalocean.com" },
    { id: "reddit", name: "Reddit", g: "Social", k: SP, base: "https://www.redditstatus.com" },
    { id: "npm", name: "npm", g: "Developer", k: SP, base: "https://status.npmjs.org" },
    { id: "squarespace", name: "Squarespace", g: "Web", k: SP, base: "https://status.squarespace.com" },
    { id: "perplexity", name: "Perplexity", g: "AI", k: SP, base: "https://status.perplexity.com" },
    { id: "cohere", name: "Cohere", g: "AI", k: SP, base: "https://status.cohere.com" },
    { id: "flyio", name: "Fly.io", g: "Cloud", k: SP, base: "https://status.flyio.net" },
    { id: "vercel", name: "Vercel", g: "Cloud", k: SP, base: "https://www.vercel-status.com" },
    { id: "render", name: "Render", g: "Cloud", k: SP, base: "https://status.render.com" },
    { id: "supabase", name: "Supabase", g: "Developer", k: SP, base: "https://status.supabase.com" },
    { id: "mongodb", name: "MongoDB", g: "Data", k: SP, base: "https://status.mongodb.com" },
    { id: "snowflake", name: "Snowflake", g: "Data", k: SP, base: "https://status.snowflake.com" },
    { id: "newrelic", name: "New Relic", g: "Developer", k: SP, base: "https://status.newrelic.com" },
    { id: "sentry", name: "Sentry", g: "Developer", k: SP, base: "https://status.sentry.io" },
    { id: "circleci", name: "CircleCI", g: "Developer", k: SP, base: "https://status.circleci.com" },
    { id: "postman", name: "Postman", g: "Developer", k: SP, base: "https://status.postman.com" },
    { id: "snyk", name: "Snyk", g: "Security", k: SP, base: "https://status.snyk.io" },
    { id: "cloudinary", name: "Cloudinary", g: "Web", k: SP, base: "https://status.cloudinary.com" },
    { id: "linear", name: "Linear", g: "Productivity", k: SP, base: "https://linearstatus.com" },
    { id: "figma", name: "Figma", g: "Productivity", k: SP, base: "https://status.figma.com" },
    { id: "dropbox", name: "Dropbox", g: "Productivity", k: SP, base: "https://status.dropbox.com" },
    { id: "box", name: "Box", g: "Productivity", k: SP, base: "https://status.box.com" },
    { id: "asana", name: "Asana", g: "Productivity", k: SP, base: "https://status.asana.com" },
    { id: "hubspot", name: "HubSpot", g: "Productivity", k: SP, base: "https://status.hubspot.com" },
    { id: "wix", name: "Wix", g: "Web", k: SP, base: "https://status.wix.com" },
    { id: "coinbase", name: "Coinbase", g: "Finance", k: SP, base: "https://status.coinbase.com" },
    { id: "1password", name: "1Password", g: "Security", k: SP, base: "https://status.1password.com" },
    { id: "proton", name: "Proton", g: "Security", k: SP, base: "https://status.proton.me" }
  ];
  var ALL = TOP.concat(MORE), DATA = {}, SNAP = [], last = 0, timer = null, tick = null, q = "";
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function ago(iso) { var t = new Date(iso).getTime(); if (isNaN(t)) return ""; var s = Math.max(0, Math.round((Date.now() - t) / 1000)); return s < 90 ? s + " s ago" : s < 5400 ? Math.round(s / 60) + " min ago" : s < 172800 ? Math.round(s / 3600) + " h ago" : Math.round(s / 86400) + " d ago"; }
  function when(iso) { var d = new Date(iso); return isNaN(d) ? "" : d.toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }); }
  function dur(a, b) { var m = Math.round((new Date(b) - new Date(a)) / 6e4); return isNaN(m) ? "" : m < 90 ? m + " min" : (m / 60).toFixed(m < 1440 ? 1 : 0) + " h"; }
  function stateOf(ind) { return ind === "none" ? "ok" : ind === "minor" ? "warn" : "bad"; }
  var LAB = { ok: "Operational", warn: "Degraded or incident", bad: "Major incident", na: "Not readable right now" };

  function parse(s, raw) {
    var inc = [], st = "ok";
    if (s.k === SP) {
      var j = JSON.parse(raw); st = stateOf((j.status || {}).indicator);
      (j.incidents || []).forEach(function (i) { inc.push({ t: i.name, since: i.created_at }); });
      var bad = (j.components || []).filter(function (c) { return c.status !== "operational" && c.name && !/^visit /i.test(c.name); });
      bad.slice(0, 5).forEach(function (c) { inc.push({ t: c.name + ": " + c.status.replace(/_/g, " "), since: c.updated_at }); });
      if (inc.length && st === "ok") st = "warn";
      return { state: st, inc: inc, comps: (j.components || []).filter(function (c) { return !/^visit /i.test(c.name) && !c.group_id === false || true; }).slice(0, 40), at: Date.now() };
    }
    if (s.k === "gcp") {
      var arr = JSON.parse(raw); arr.filter(function (i) { return !i.end; }).slice(0, 8).forEach(function (i) { inc.push({ t: (i.service_name || "Service") + ": " + String(i.external_desc || "").slice(0, 140), since: i.begin }); if (/high/i.test(i.severity || "")) st = "bad"; else if (st !== "bad") st = "warn"; });
      return { state: st, inc: inc, hist: arr.slice(0, 8), at: Date.now() };
    }
    var doc = new DOMParser().parseFromString(raw, "text/xml"), items = [].slice.call(doc.querySelectorAll("item")), cut = Date.now() - 6 * 36e5;
    var hist = items.slice(0, 12).map(function (it) { return { t: (it.querySelector("title") || {}).textContent || "", d: (it.querySelector("pubDate") || {}).textContent || "", b: ((it.querySelector("description") || {}).textContent || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 500) }; });
    hist.forEach(function (h) { if (new Date(h.d).getTime() > cut && !/operating normally|resolved/i.test(h.t + h.b.slice(0, 80))) inc.push({ t: h.t, since: new Date(h.d).toISOString() }); });
    return { state: inc.length ? "warn" : "ok", inc: inc, hist: hist, at: Date.now() };
  }
  function url(s) { return s.k === SP ? s.base + "/api/v2/summary.json" : s.url; }
  function fetchOne(s) {
    return fetch(url(s), { cache: "no-store" }).then(function (r) { if (!r.ok) throw new Error("status " + r.status); return r.text(); }).then(function (raw) { DATA[s.id] = parse(s, raw); }).catch(function (e) { DATA[s.id] = { state: "na", inc: [], at: Date.now(), err: String(e.message || e) }; }).then(function () { last = Date.now(); });
  }
  function live() { return ALL.filter(function (s) { return s.k !== "snap"; }); }
  function fetchAll() { return Promise.all(live().map(fetchOne)).then(paint); }
  function snapFor(s) { var n = s.name; var x = SNAP.filter(function (y) { return y.name === n; })[0]; return x ? { state: x.state, inc: (x.incidents || []).map(function (i) { return { t: i.t, since: i.since }; }), hist: x.history || [], at: new Date(x.asof).getTime(), snap: x.asof, page: x.page } : { state: "na", inc: [], at: 0 }; }
  function dOf(s) { return s.k === "snap" ? snapFor(s) : (DATA[s.id] || { state: "na", inc: [], at: 0 }); }
  var FILT = "all", GRP = "", SHOWALL = false;
  function tile(s) {
    var d = dOf(s), n = d.inc.length, line = d.state === "ok" ? "Operational" : d.state === "na" ? "Not readable right now" : n + (n === 1 ? " open incident" : " open incidents");
    return '<div class="otile ' + d.state + '" role="button" tabindex="0" data-o="' + s.id + '" title="' + esc(d.inc[0] ? d.inc[0].t : s.name) + '"><div class="ot-n"><span class="od ' + d.state + '"></span>' + esc(s.name) + '</div><div class="ot-s">' + esc(line) + '</div><div class="ot-t">' + esc(s.g) + "</div></div>";
  }
  function paint() {
    var g = document.getElementById("o-grid"); if (!g) return;
    var ql = q.trim().toLowerCase();
    var narrow = !ql && !GRP && FILT === "all" && !SHOWALL;
    var list = (narrow ? ALL.slice(0, 6) : ALL).filter(function (s) { var d = dOf(s); return (!ql || (s.name + " " + s.g).toLowerCase().indexOf(ql) >= 0) && (!GRP || s.g === GRP) && (FILT === "all" || (FILT === "ok" ? d.state === "ok" : d.state !== "ok")); });
    g.innerHTML = list.map(tile).join("") || '<div class="empty" style="grid-column:1/-1">No service matches. Try another name or filter.</div>';
    var mb = document.getElementById("o-all"); if (mb) mb.innerHTML = narrow ? '<button class="btn" data-all="1">Show all ' + ALL.length + " services</button>" : "";
    var c = { ok: 0, warn: 0, bad: 0, na: 0 }; ALL.forEach(function (s) { c[dOf(s).state]++; });
    var sum = document.getElementById("o-sum"); if (sum) sum.innerHTML = '<button class="pill' + (FILT === "all" ? " on" : "") + '" data-f="all">All ' + ALL.length + '</button><button class="pill' + (FILT === "ok" ? " on" : "") + '" data-f="ok"><span class="od ok"></span>' + c.ok + ' operational</button><button class="pill' + (FILT === "bad" ? " on" : "") + '" data-f="bad"><span class="od warn"></span>' + (c.warn + c.bad) + ' with incidents</button>' + (c.na ? '<span class="muted" style="margin-left:8px">' + c.na + " not readable</span>" : "");
  }
  function paintOne(s) { var el = document.querySelector('[data-o="' + s.id + '"]'); if (el) { el.outerHTML = tile(s); } var sum = document.getElementById("o-sum"); if (sum) { var c = { ok: 0, warn: 0, bad: 0, na: 0 }; ALL.forEach(function (x) { c[dOf(x).state]++; }); var bs = sum.querySelectorAll("button"); if (bs[1]) bs[1].lastChild.textContent = c.ok + " operational"; if (bs[2]) bs[2].lastChild.textContent = (c.warn + c.bad) + " with incidents"; } }
  function drawer(s, open) {
    var d = dOf(s), h = "<h2>" + esc(s.name) + '</h2><p><span class="osp ' + d.state + '">' + LAB[d.state] + '</span> <span class="muted">' + esc(s.g) + "</span></p>";
    h += '<div id="o-tl"><p class="muted">Loading the incident timeline.</p></div><p style="margin-top:14px"><a class="btn" href="' + esc(s.page || s.base || (snapFor(s).page || "#")) + '" target="_blank" rel="noopener noreferrer">Open the provider\'s own status page</a></p>';
    open(h);
    var el = function () { return document.getElementById("o-tl"); };
    function timeline(items) { if (el()) el().innerHTML = items || '<p class="muted">The provider lists no recent incidents.</p>'; }
    function inc(title, st, start, end, updates, impact) {
      return '<div class="otl"><h4>' + esc(title) + '</h4><div class="muted">' + esc(when(start)) + (end ? " to " + esc(when(end)) + " (" + esc(dur(start, end)) + ")" : end === null ? "" : " &middot; ongoing") + (impact ? " &middot; " + esc(impact) : "") + (st ? ' &middot; <b>' + esc(st) + "</b>" : "") + '</div><ol class="otu">' + (updates || []).map(function (u) { return "<li><b>" + esc(u.s || "") + '</b> <span class="muted">' + esc(when(u.t)) + "</span><p>" + esc(String(u.b || "").slice(0, 600)) + "</p></li>"; }).join("") + "</ol></div>";
    }
    if (s.k === SP) {
      fetch(s.base + "/api/v2/incidents.json", { cache: "no-store" }).then(function (r) { return r.json(); }).then(function (j) {
        var comps = (DATA[s.id] || {}).comps || [], cs = comps.filter(function (c) { return c.status !== "operational"; });
        var out = (cs.length ? '<div class="mini2">Parts not operational now</div><ul class="oil">' + cs.map(function (c) { return "<li>" + esc(c.name) + ": " + esc(c.status.replace(/_/g, " ")) + "</li>"; }).join("") + "</ul>" : "") + '<div class="mini2">Recent incidents</div>';
        out += (j.incidents || []).slice(0, 6).map(function (i) { return inc(i.name, i.status, i.created_at, i.resolved_at, (i.incident_updates || []).slice().reverse().map(function (u) { return { s: u.status, t: u.created_at, b: u.body }; }), i.impact); }).join("");
        timeline(out);
      }).catch(function () { timeline('<p class="muted">The incident history could not be read from your browser.</p>'); });
    } else if (s.k === "gcp") {
      var arr = (DATA[s.id] || {}).hist || []; timeline('<div class="mini2">Recent incidents</div>' + arr.slice(0, 6).map(function (i) { return inc((i.service_name || "") + ": " + String(i.external_desc || "").slice(0, 120), i.status_impact || i.severity, i.begin, i.end, (i.updates || []).slice().reverse().map(function (u) { return { s: u.status, t: u.created, b: u.text }; }), i.severity); }).join(""));
    } else if (s.k === "aws") {
      var cut2 = Date.now() - 30 * 864e5, hs = ((DATA[s.id] || {}).hist || []).filter(function (x) { return new Date(x.d).getTime() > cut2; }); timeline(hs.length ? '<div class="mini2">Events in the AWS Health feed, last 30 days</div>' + hs.slice(0, 8).map(function (x) { return inc(x.t, "", new Date(x.d).toISOString(), null, [{ s: "", t: new Date(x.d).toISOString(), b: x.b }]); }).join("") : "<p>AWS lists no events in its public health feed for the last 30 days.</p>");
    } else {
      var sn = snapFor(s); timeline((sn.hist || []).length ? '<div class="mini2">Recent incidents</div>' + sn.hist.slice(0, 6).map(function (i) { return inc(i.t, i.st, i.start, i.end, i.updates); }).join("") : '<p><b>' + esc(s.name) + ' reports no open incidents right now.</b></p><p class="muted">' + (sn.snap ? "Last checked " + esc(when(sn.snap)) + ". " : "") + 'Its public feed lists only incidents that are still open, so past ones are not shown here. ' + (s.name === "Microsoft Azure" ? '<a href="https://azure.status.microsoft/en-us/status/history/" target="_blank" rel="noopener noreferrer">See Azure\'s own incident history</a>.' : "Older incidents are on its own status page.") + "</p>");
    }
  }
  var rr = 0;
  function render(ctx) {
    var view = ctx.view; clearInterval(timer); clearInterval(tick);
    var groups = []; ALL.forEach(function (s) { if (groups.indexOf(s.g) < 0) groups.push(s.g); }); groups.sort();
    view.innerHTML = '<div class="ph"><h1>Outages</h1><p>Live status for the services most of us depend on, read straight from each provider\'s own feed. Each service is re-checked in turn, one every second. An outage is not proof of an attack. <span id="o-ago" class="muted"></span></p></div><div class="filters mt"><input type="search" id="o-q" placeholder="Search a service, for example Slack, Zoom or Stripe" aria-label="Search a service"><select id="o-g" aria-label="Kind of service"><option value="">All categories</option>' + groups.map(function (g) { return "<option>" + esc(g) + " (" + ALL.filter(function (s) { return s.g === g; }).length + ")</option>"; }).join("") + '</select><span id="o-sum" class="osum"></span></div><div class="ogrid" id="o-grid"></div><p id="o-all" style="margin-top:14px"></p>';
    function snap() { return fetch("https://raw.githubusercontent.com/areeebs/kryptik/live/status.json?t=" + Math.floor(Date.now() / 60000), { cache: "no-store" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).catch(function () { return fetch("data/threatmap.json", { cache: "no-cache" }).then(function (r) { return r.json(); }); }).then(function (j) { SNAP = j.status || SNAP; paint(); }).catch(function () { }); }
    snap(); var st2 = setInterval(function () { if (!document.getElementById("o-grid")) { clearInterval(st2); return; } snap(); }, 60000);
    paint();
    view.oninput = function (e) { if (e.target.id === "o-q") { q = e.target.value; paint(); } };
    view.onchange = function (e) { if (e.target.id === "o-g") { GRP = e.target.value.replace(/ \(\d+\)$/, ""); paint(); } };
    view.onclick = function (e) { var f = e.target.closest("[data-f]"); if (e.target.closest("[data-all]")) { SHOWALL = true; paint(); return; } if (f) { FILT = f.dataset.f; paint(); return; } var c = e.target.closest("[data-o]"); if (c) { var s = ALL.filter(function (x) { return x.id === c.dataset.o; })[0]; if (s) drawer(s, ctx.drawer); } };
    view.onkeydown = function (e) { if (e.key === "Enter" || e.key === " ") { var c = e.target.closest("[data-o]"); if (c) { e.preventDefault(); c.click(); } } };
    fetchAll();
    timer = setInterval(function () { if (document.hidden) return; var l = live(); rr = (rr + 1) % l.length; fetchOne(l[rr]).then(function () { paintOne(l[rr]); }); }, 1000);
    tick = setInterval(function () {
      var el = document.getElementById("o-ago"); if (!el) { clearInterval(timer); clearInterval(tick); return; }
      el.textContent = last ? "Live." : "Checking now.";
    }, 1000);
  }
  G.Outages = { render: render };
})();
