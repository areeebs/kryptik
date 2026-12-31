/* KRYPTIK front end. Static site, no framework. Every value from a feed goes through esc(). */
(function () {
  "use strict";
  /* Do not let another site frame this page (GitHub Pages cannot send frame-ancestors). */
  if (window.top !== window.self) { try { window.top.location = window.self.location; } catch (e) { document.documentElement.innerHTML = ""; } }
  /* Every time KRYPTIK opens it starts on the Overview, whatever page was in the address. */
  try { if (location.hash && location.hash !== "#/overview") history.replaceState(null, "", location.pathname + location.search + "#/overview"); } catch (e) { }
  var C = window.Charts, esc = C.esc, fmt = C.fmt, PAL = C.PAL;
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var CFG = window.KRYPTIK || {};
  var D = {}, IDX = {}, view = $("#view");
  var SRC = { thn: "THN", bleeping: "BC", krebs: "KoS", darkreading: "DR", securityweek: "SW", hn: "HN", gti: "GTI", mstic: "MSTIC", msdef: "MDE", mssent: "SEN", unit42: "U42", talos: "TAL", s1: "S1", securelist: "KL", checkpoint: "CPR", eset: "ESET", dfir: "DFIR", redcanary: "RC", sans: "SANS", cisa: "CISA", crowdstrike: "CS", rapid7: "R7", huntress: "HNT", proofpoint: "PP", malwarebytes: "MWB", p0: "P0", wiz: "WIZ", qualys: "QLY", arcticwolf: "AW", therecord: "REC", helpnet: "HNS", cybdive: "CD", zdi: "ZDI", ncsc: "NCSC", certeu: "CERT" };
  var GCOL = { "News": "#ff9a8a", "Threat intel": "#3f8cff", "Advisories": "#ff2e3f", "Custom": "#9ad0ff" };

  /* ---------- helpers ---------- */
  window.safeUrl = safeUrl;
  /* "Install as app": the browser offers it once the manifest and worker are in place. */
  window.addEventListener("beforeinstallprompt", function (e) { e.preventDefault(); window.__installPrompt = e; });
  window.addEventListener("appinstalled", function () { window.__installPrompt = null; });
  if ("serviceWorker" in navigator && location.protocol === "https:") window.addEventListener("load", function () { navigator.serviceWorker.register("sw.js").catch(function () { }); });
  function safeUrl(u) { try { var x = new URL(u, location.href); return /^https?:$/.test(x.protocol) ? x.href : "#"; } catch (e) { return "#"; } }
  function ext(u, text, cls) { return '<a class="' + (cls || "") + '" href="' + esc(safeUrl(u)) + '" target="_blank" rel="noopener noreferrer">' + text + "</a>"; }
  function ago(iso) { var s = (Date.now() - new Date(iso).getTime()) / 1000; if (s < 90) return "just now"; if (s < 3600) return Math.round(s / 60) + " min ago"; if (s < 86400) return Math.round(s / 3600) + " h ago"; var d = Math.round(s / 86400); return d + (d === 1 ? " day ago" : " days ago"); }
  function pct(n) { return n == null ? "n/a" : (n * 100 < 1 ? (n * 100).toFixed(2) : (n * 100).toFixed(1)) + "%"; }
  function prioCol(p) { return p >= 90 ? "#ff2e3f" : p >= 75 ? "#ff7a6b" : p >= 55 ? "#5b8fd6" : "#3a6fa8"; }
  function toast(m) { var t = $("#toast"); t.textContent = m; t.classList.add("on"); clearTimeout(toast.t); toast.t = setTimeout(function () { t.classList.remove("on"); }, 1800); }
  function download(name, text, type) { var a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type: type || "text/plain" })); a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(a.href); }, 2000); }
  function code(text, lang) { return '<div class="code"><button class="cp" data-copy>Copy</button><pre aria-label="' + esc(lang || "code") + '">' + esc(text) + "</pre></div>"; }
  function pill(t, cls, href) { return href ? '<a class="pill ' + (cls || "") + '" href="' + esc(href) + '">' + esc(t) + "</a>" : '<span class="pill ' + (cls || "") + '">' + esc(t) + "</span>"; }
  function srcLabel(s) { var m = IDX.src[s] || {}; return (m.name ? String(m.name).replace(/[^A-Za-z0-9]/g, "").slice(0, 4) : String(s).slice(0, 4)).toUpperCase(); }
  function srcBadge(s) { var m = IDX.src[s] || {}; return '<span class="st-src' + ((SRC[s] || srcLabel(s)).length > 3 ? ' long' : '') + '" style="color:' + (GCOL[m.group] || "#dbe9f7") + '" data-tip="' + esc(m.name || s) + '">' + esc(SRC[s] || srcLabel(s)) + "</span>"; }
  function load(u, d) { return fetch(u, { cache: "no-cache" }).then(function (r) { if (!r.ok) throw new Error(u); return r.json(); }).catch(function () { return d; }); }

  function story(n, o) {
    o = o || {}; var m = IDX.src[n.s] || {};
    var tags = n.c.slice(0, 3).map(function (c) { return pill(c, IDX.kev[c] ? "red" : "yel", "#/vulns/" + c); }).join("") +
      n.a.slice(0, 2).map(function (a) { return IDX.actor[a] ? pill(IDX.actor[a].name, "blu", "#/actors/" + a) : ""; }).join("");
    return '<div class="story">' + srcBadge(n.s) + '<div style="min-width:0"><a href="' + esc(safeUrl(n.u)) + '" target="_blank" rel="noopener noreferrer"><div class="st-t">' + esc(n.t) + "</div></a>" +
      '<div class="st-m"><span>' + esc(m.name || n.s) + '</span><span data-ago="' + esc(n.d) + '">' + ago(n.d) + "</span>" + (tags ? '<span class="tags">' + tags + "</span>" : "") + "</div>" +
      (o.full && n.x ? '<div class="st-x">' + esc(n.x) + "</div>" : "") + "</div></div>";
  }

  /* ---------- data and indexes ---------- */
  function index() {
    if (window.KSources) KSources.apply(D);
    IDX.actor = {}; D.actors.forEach(function (a) { IDX.actor[a.id] = a; });
    IDX.tech = {}; D.techniques.forEach(function (t) { IDX.tech[t.id] = t; });
    IDX.kev = {}; D.kev.forEach(function (k) { IDX.kev[k.id] = k; });
    IDX.src = {}; (D.news.sources || []).forEach(function (s) { IDX.src[s.id] = s; });
    IDX.cveActors = {}; D.actors.forEach(function (a) { (a.cves || []).forEach(function (c) { (IDX.cveActors[c] = IDX.cveActors[c] || []).push(a); }); });
    IDX.cveNews = {}; (D.news.items || []).forEach(function (n) { n.c.forEach(function (c) { (IDX.cveNews[c] = IDX.cveNews[c] || []).push(n); }); });
    IDX.actorNews = {}; (D.news.items || []).forEach(function (n) { n.a.forEach(function (a) { (IDX.actorNews[a] = IDX.actorNews[a] || []).push(n); }); });
    IDX.techActors = {}; D.actors.forEach(function (a) { a.techniques.forEach(function (t) { (IDX.techActors[t] = IDX.techActors[t] || []).push(a); }); });
    IDX.names = {}; D.tactics.forEach(function (t) { IDX.names[t.id] = t.name; });
    var s = [];
    D.actors.forEach(function (a) { s.push({ k: "Actor", id: a.id, t: a.name, x: [a.name].concat(a.aliases).join(" ").toLowerCase(), h: "#/actors/" + a.id, s: a.aliases.slice(0, 2).join(", ") }); });
    D.techniques.forEach(function (t) { s.push({ k: t.id, id: t.id, t: t.name, x: (t.id + " " + t.name).toLowerCase(), h: "#/hunts/" + t.id, s: "technique" }); });
    D.kev.forEach(function (v) { s.push({ k: v.id, id: v.id, t: v.name || v.id, x: (v.id + " " + v.name + " " + v.vendor + " " + v.product).toLowerCase(), h: "#/vulns/" + v.id, s: v.vendor }); });
    (D.news.items || []).forEach(function (n) { s.push({ k: "News", id: n.id, t: n.t, x: n.t.toLowerCase(), h: n.u, ext: 1, s: (IDX.src[n.s] || {}).name }); });
    IDX.search = s;
  }
  function huntFor(tid) { return D.hunts.techniques[tid] || D.hunts.techniques[(tid || "").split(".")[0]] || null; }
  function rulesFor(tid) { var c = D.community.by_technique || {}, a = c[tid] || { sigma: [], sentinel: [], sigma_n: 0, sentinel_n: 0 }; return a; }
  function ruleCount(tid) { var r = rulesFor(tid); return r.sigma_n + r.sentinel_n; }

  /* ---------- auth ---------- */
  var USER = null;
  function saveUser(u) { USER = u; try { localStorage.setItem("kryptik_user", JSON.stringify(u)); } catch (e) { } }
  function loadUser() { try { return JSON.parse(localStorage.getItem("kryptik_user") || "null"); } catch (e) { return null; } }
  function jwt(t) { try { var p = t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"); return JSON.parse(decodeURIComponent(atob(p).split("").map(function (c) { return "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2); }).join(""))); } catch (e) { return null; } }
  function enter(u, instant) {
    saveUser(u); drawMe();
    if (instant) $("#login").style.transition = "none";
    document.body.classList.remove("locked"); $("#app").hidden = false;
    if (!location.hash) { try { history.replaceState(null, "", "#/overview"); } catch (e) { } }
    if (!instant && window.KBG) KBG.burst();
    route();
    if (window.KBG) setTimeout(KBG.rescroll, 50);
    if (!instant && window.Settings) Settings.welcome(u);
  }
  function doSignOut() {
    try { localStorage.removeItem("kryptik_user"); } catch (e) { }
    if (window.google && google.accounts) google.accounts.id.disableAutoSelect();
    USER = null; $("#app").hidden = true; document.body.classList.add("locked");
    var s1 = $("#lg-step1"), s2 = $("#lg-step2"); if (s1 && s2) { s1.hidden = false; s2.hidden = true; $("#login").classList.remove("step2"); }
    if (window.KBG) KBG.show(); history.replaceState(null, "", "#/overview");
  }
  function drawMe() { Settings.mount($("#me"), USER, { signOut: doSignOut }); }
  /* Sign in screen: the wordmark centred with one thin scan beam and a cursor crosshair. No widgets. */
  var LG_RAF = 0;
  function loginWidgets() {
    var root = $("#login"); if (!root) return;
    root.querySelectorAll("#net,#net2,.lg-cap,.lg-tip").forEach(function (n) { n.remove(); }); cancelAnimationFrame(LG_RAF);
    var cv = document.createElement("canvas"); cv.id = "net"; cv.setAttribute("aria-hidden", "true"); root.insertBefore(cv, root.firstChild);
    var cv2 = document.createElement("canvas"); cv2.id = "net2"; cv2.setAttribute("aria-hidden", "true"); root.insertBefore(cv2, root.firstChild); var g2 = cv2.getContext("2d");
    var g = cv.getContext("2d"), W = 0, H = 0, DP = Math.min(1.5, window.devicePixelRatio || 1), Z = 1, mx = -999, my = -999, sm = [-999, -999], reduce = matchMedia("(prefers-reduced-motion: reduce)").matches, lastKey = "";
    function size() { W = innerWidth; H = innerHeight; cv.width = W * DP; cv.height = H * DP; cv2.width = W; cv2.height = H; Z = parseFloat(getComputedStyle(document.documentElement).zoom) || 1; cv.style.width = cv2.style.width = (W / Z) + "px"; cv.style.height = cv2.style.height = (H / Z) + "px"; g.setTransform(DP, 0, 0, DP, 0, 0); g2.setTransform(1, 0, 0, 1, 0, 0); lastBack = 0; }
    size(); addEventListener("resize", size);
    root.addEventListener("mousemove", function (e) { mx = e.clientX; my = e.clientY; });
    root.addEventListener("mouseleave", function () { mx = my = -999; });
    var HH = [], HEXC = "0123456789abcdef", KINDS = [["md5", 32], ["sha1", 40], ["sha256", 64], ["sha256", 64]];
    function rh(n) { var o = ""; for (var i = 0; i < n; i++) o += HEXC.charAt((Math.random() * 16) | 0); return o; }
    function newHash(first) { var k = KINDS[(Math.random() * KINDS.length) | 0], long = k[1] > 40; return { s: k[0] + ":" + rh(long ? 40 : k[1]) + (long ? "..." : ""), x: Math.random() * .8, y: Math.random() < .6 ? .03 + Math.random() * .17 : .74 + Math.random() * .1, vx: (Math.random() < .5 ? -1 : 1) * (4 + Math.random() * 8), t0: first ? -Math.random() * 9000 : 0, life: 9000 + Math.random() * 6000, blue: Math.random() < .25 }; }
    for (var hi = 0; hi < 11; hi++) HH.push(newHash(true));
    var lastBack = 0;
    function drawBack(t) {
      g2.clearRect(0, 0, W, H);
      // drifting hashes
      if (!reduce && W > 700) {
        g2.font = "11px monospace"; g2.textAlign = "left";
        for (var hj = 0; hj < HH.length; hj++) {
          var h = HH[hj]; if (!h.start) h.start = t + h.t0; var age = t - h.start;
          if (age > h.life) { HH[hj] = newHash(false); HH[hj].start = t; continue; }
          if (age < 0) continue;
          var f = Math.sin(age / h.life * Math.PI), hx = h.x * W + h.vx * age / 1000, hy = h.y * H;
          g2.fillStyle = (h.blue ? "rgba(140,185,255," : "rgba(255,120,135,") + (.6 * f).toFixed(3) + ")"; g2.fillText(h.s, hx, hy);
        }
      }
      // slow rain of faint code characters behind everything
      if (!reduce) {
        var CS = 34, cols = Math.ceil(W / CS), HX = "0123456789ABCDEF"; g2.font = "12px monospace"; g2.textAlign = "center";
        for (var ci = 0; ci < cols; ci++) {
          var sp = 14 + ((ci * 37) % 23) * 1.6, len = 6 + (ci * 13) % 9, off = (ci * 977) % 1000, head = ((t * .001 * sp + off) % (H + len * 16 + 200)) - 60;
          for (var li = 0; li < len; li++) {
            var yy = head - li * 16; if (yy < 0 || yy > H) continue;
            var ch = HX.charAt((ci * 7 + li * 5 + Math.floor(t / 380 + ci)) & 15), fa = (1 - li / len) * (li === 0 ? .9 : .32), blue = (ci % 5) === 0;
            g2.fillStyle = (blue ? "rgba(120,170,255," : "rgba(255,90,110,") + fa.toFixed(3) + ")"; g2.fillText(ch, ci * CS + CS / 2, yy);
          }
        }
      }
    }
    function frame(t) {
      LG_RAF = requestAnimationFrame(frame);
      if (!document.body.classList.contains("locked") || document.hidden) return;
      var key = innerWidth + "x" + innerHeight; if (key !== lastKey) { lastKey = key; size(); }
      g.clearRect(0, 0, W, H);
      if (t - lastBack > 48) { lastBack = t; drawBack(t); }
      var b = window.LG_WB, tp = window.LG_WT, x0 = window.LG_WX, x1 = x0 + window.LG_WW;
      if (b) {
        // ruler under the name
        var y = b + 22; g.strokeStyle = "rgba(255,255,255,.16)"; g.lineWidth = 1; g.beginPath(); g.moveTo(x0, y + .5); g.lineTo(x1, y + .5); g.stroke();
        g.beginPath(); for (var x = x0; x <= x1; x += (x1 - x0) / 70) { var big = Math.round((x - x0) / ((x1 - x0) / 70)) % 10 === 0; g.moveTo(x + .5, y); g.lineTo(x + .5, y + (big ? 9 : 4)); } g.stroke();
        // one beam crossing the name every few seconds
        if (!reduce) {
          var cyc = 7000, ph = (t % cyc) / cyc, e = ph < .45 ? ph / .45 : 2, bx = x0 + (x1 - x0) * (e < 1 ? (e < .5 ? 2 * e * e : 1 - Math.pow(-2 * e + 2, 2) / 2) : 2);
          if (e < 1) {
            var gr = g.createLinearGradient(bx - 90, 0, bx + 2, 0); gr.addColorStop(0, "rgba(255,46,63,0)"); gr.addColorStop(1, "rgba(255,80,98,.28)");
            g.fillStyle = gr; g.fillRect(bx - 90, tp - 10, 92, b - tp + 20);
            g.fillStyle = "rgba(255,235,238,.9)"; g.fillRect(bx, tp - 18, 1.5, b - tp + 36);
            g.fillStyle = "rgba(255,70,90,.95)"; g.fillRect(bx - 3, y - 2, 7, 5);
          }
        }
        // crosshair that follows the cursor
        if (mx > -900) {
          sm[0] += (mx - sm[0]) * .2; sm[1] += (my - sm[1]) * .2; if (sm[0] < -900) { sm[0] = mx; sm[1] = my; }
          g.strokeStyle = "rgba(255,255,255,.12)"; g.beginPath(); g.moveTo(sm[0] + .5, 0); g.lineTo(sm[0] + .5, H); g.moveTo(0, sm[1] + .5); g.lineTo(W, sm[1] + .5); g.stroke();
          g.strokeStyle = "rgba(255,70,90,.8)"; g.strokeRect(sm[0] - 7.5, sm[1] - 7.5, 15, 15);
        } else { sm[0] = sm[1] = -999; }
      }
    }
    LG_RAF = requestAnimationFrame(frame);
  }
  function initLogin() {
    var s = D.summary, c = s.counts || {};
    try { loginWidgets(); } catch (e) { console.error("loginWidgets", e); }
    var s1 = $("#lg-step1"), s2 = $("#lg-step2");
    $("#enterk").onclick = function () { s1.hidden = true; s2.hidden = false; $("#login").classList.add("step2"); setTimeout(function () { var n = $("#lg-name"); if (n) n.focus(); }, 60); };
    $("#lg-back").onclick = function () { s2.hidden = true; s1.hidden = false; $("#login").classList.remove("step2"); };
    var gd = $("#godark"), ld = $("#leavedark"); if (gd) gd.onclick = function () { location.hash = "#/osint"; }; if (ld) ld.onclick = function () { location.hash = "#/overview"; };
    $("#guest").onclick = function () { enter({ name: "Guest", provider: "guest" }); };
    $("#lg-form").onsubmit = function (e) { e.preventDefault(); var nm = $("#lg-name").value.trim().slice(0, 40); if (nm) enter({ name: nm, provider: "local" }); };
    var note = $("#g-note");
    if (CFG.googleClientId) {
      var sc = document.createElement("script"); sc.src = "https://accounts.google.com/gsi/client"; sc.async = true;
      sc.onload = function () {
        var tc = google.accounts.oauth2.initTokenClient({
          client_id: CFG.googleClientId, scope: "openid email profile",
          callback: function (r) {
            if (!r || !r.access_token) { note.textContent = "Google sign in was cancelled."; return; }
            fetch("https://www.googleapis.com/oauth2/v3/userinfo", { headers: { Authorization: "Bearer " + r.access_token } }).then(function (x) { return x.json(); }).then(function (p) {
              if (!p || !p.email) throw 0; enter({ name: p.name || p.email, email: p.email, picture: p.picture, provider: "google" });
            }).catch(function () { note.textContent = "Google sign in did not finish. Please try again."; });
          },
          error_callback: function (e) {
            if (e && e.type === "popup_failed_to_open") {
              // The browser blocked the Google window. Show Google's own button, which needs no pop-up.
              note.textContent = "Your browser blocked the Google window. Allow pop-ups for this site, or use the button below.";
              try { google.accounts.id.initialize({ client_id: CFG.googleClientId, callback: function (r) { var p = jwt(r.credential); if (p) enter({ name: p.name || p.email, email: p.email, picture: p.picture, provider: "google" }); } }); var fb = $("#g-fb"); fb.hidden = false; fb.innerHTML = ""; google.accounts.id.renderButton(fb, { theme: "filled_black", size: "large", shape: "rectangular", width: 300, text: "continue_with" }); } catch (x) { }
            } else note.textContent = "Google sign in was cancelled.";
          }
        });
        var inApp = /LinkedInApp|FBAN|FBAV|Instagram|Line\/|MicroMessenger|Snapchat|TikTok|; wv\)/i.test(navigator.userAgent);
        if (inApp) {
          note.textContent = "Google blocks sign in inside this app. Open this page in Chrome or Safari to use Google, or continue as a guest.";
          var cb = $("#g-fb"); cb.hidden = false; cb.innerHTML = '<button class="btn" type="button" id="g-copy">Copy page link</button>';
          $("#g-copy").onclick = function () { var u = location.origin + location.pathname; (navigator.clipboard ? navigator.clipboard.writeText(u) : Promise.reject()).then(function () { $("#g-copy").textContent = "Link copied. Paste it in Chrome or Safari."; }).catch(function () { $("#g-copy").textContent = u; }); };
        }
        var gb = $("#g-btn"); gb.hidden = false; gb.onclick = function () { note.textContent = ""; tc.requestAccessToken({ prompt: "select_account" }); }; var g1 = $("#g-btn1"); if (g1) { g1.hidden = false; g1.onclick = function () { gb.click(); }; }
        if (!inApp) note.textContent = "Your name and photo are read in your browser. KRYPTIK stores nothing on a server.";
      };
      sc.onerror = function () { note.textContent = "Google sign in could not load. You can still enter as a guest."; };
      document.head.appendChild(sc);
    } else {
      // Google sign in is off until a client ID is set in config.js. Visitors just see the guest button.
      note.textContent = "";
    }
  }

  /* ---------- router ---------- */
  var cur = "";
  function route() {
    if (!USER) return;
    var h = (location.hash || "#/overview").replace(/^#\//, "").split("/"), v = h[0] || "overview", arg = decodeURIComponent(h.slice(1).join("/"));
    closeDrawer(true);
    if (v === "osint" && /^rules(\/|$)/.test(arg)) { location.replace("#/rules" + arg.slice(5).replace(/^(?!\/|$)/, "/")); return; }
    if (!Object.prototype.hasOwnProperty.call(VIEWS, v)) v = "overview";
    var fn = VIEWS[v];
    cur = v; if (window.KBG && KBG.pause) KBG.pause(v === "map"); /* the map covers the background, so stop animating it */
    $$("#nav a").forEach(function (a) { a.classList.toggle("on", a.dataset.r === v); });
    var og = v === "osint" && window.Osint ? Osint.groupOf(arg.split("/")[0]) : "";
    if (window.Ops) { Ops.sync(v === "osint"); if (v === "osint") Ops.mark(arg.split("/")[0] || "start"); }
    $("#side").classList.remove("open");
    view.innerHTML = ""; view.classList.remove("fade"); void view.offsetWidth; view.classList.add("fade");
    view.onclick = view.onchange = view.oninput = view.onmousemove = view.ondragover = view.ondragleave = view.ondrop = null; // a page never inherits the last page's handlers
    fn(arg); window.scrollTo(0, 0);
    if (arg && v !== "feed" && v !== "osint") { var bb = document.createElement("button"); bb.type = "button"; bb.className = "backbtn"; bb.innerHTML = "&larr; Back"; bb.onclick = function () { if (history.length > 1) history.back(); else location.hash = "#/" + v; }; view.insertBefore(bb, view.firstChild); }
    document.title = "KRYPTIK | " + ({ overview: "Overview", feed: "Threat feed", actors: "Threat actors", breaches: "Breached companies", vulns: "Vulnerabilities", iocs: "Indicators", matrix: "ATT&CK matrix", hunts: "Hunt library", coverage: "My coverage", lookup: "Lookup", rules: "Detection rules", risk: "Forecast and risk", map: "Live threat map", outages: "Outages", osint: "OSINT", myfeed: "My feed", integrate: "Integrations", about: "Sources and method", health: "Data health" }[v] || "Live threat intelligence");
  }
  /* Collapsed menu: the icons alone say little, so hovering or focusing one names it. */
  (function () {
    var tip = null;
    function label(el) {
      var t = el.getAttribute("data-tipname"); if (t) return t;
      var sp = el.querySelector(".gl") || el.querySelector("[data-t]") || el.querySelector("b"); t = (sp && sp.textContent) || el.getAttribute("aria-label") || el.textContent || "";
      return t.replace(/\s+/g, " ").trim();
    }
    function show(el) {
      if (!document.body.classList.contains("mini")) return;
      var t = label(el); if (!t) return;
      if (!tip) { tip = document.createElement("div"); tip.id = "navtip"; tip.setAttribute("role", "tooltip"); document.body.appendChild(tip); }
      tip.textContent = t; var r = el.getBoundingClientRect(); tip.style.left = Math.round(r.right + 10) + "px"; tip.style.top = Math.round(r.top + r.height / 2) + "px"; tip.classList.add("on");
    }
    function hide() { if (tip) tip.classList.remove("on"); }
    var SEL = ".side nav a, .side summary, .side .godark, .side .leavedark, .side .collapse";
    document.addEventListener("mouseover", function (e) { var el = e.target.closest && e.target.closest(SEL); if (el) show(el); else hide(); });
    document.addEventListener("focusin", function (e) { var el = e.target.closest && e.target.closest(SEL); if (el) show(el); });
    ["mouseleave", "focusout", "scroll", "click"].forEach(function (ev) { document.addEventListener(ev, hide, true); });
  })();
  addEventListener("hashchange", route);

  /* ---------- drawer ---------- */
  function openDrawer(html, hash) { $("#drawer-body").innerHTML = html; $("#drawer").hidden = false; $(".sheet").scrollTop = 0; if (hash) history.replaceState(null, "", hash); document.body.style.overflow = "hidden"; }
  function closeDrawer(silent) { if ($("#drawer").hidden) return; $("#drawer").hidden = true; document.body.style.overflow = ""; if (!silent) history.replaceState(null, "", "#/" + cur); }

  /* ---------- OVERVIEW ---------- */
  function overview() {
    var s = D.summary, items = D.news.items || [], now = Date.now();
    var fresh7 = s.kev_fresh7 || 0, fresh30 = D.kev.filter(function (k) { return k.days != null && k.days <= 30; });
    var ransom30 = fresh30.filter(function (k) { return k.ransom; }).length;
    var n24 = items.filter(function (n) { return now - new Date(n.d) < 864e5; }).length;
    var top = items.filter(function (n) { return n.c.length || n.a.length; })[0] || items[0];
    var ta = (s.trending_actors || [])[0], tc = (s.trending_cves || [])[0];
    var lede = [];
    if (ta) lede.push(esc(ta.name) + " is the most discussed actor in the last two weeks.");
    if (tc) lede.push(esc(tc.id) + (tc.name ? " (" + esc(tc.name) + ")" : "") + " is the most mentioned CVE" + (tc.kev ? " and is on the CISA exploited list." : "."));
    lede.push(fmt(ransom30) + " of the " + fmt(fresh30.length) + " vulnerabilities added in 30 days are tied to ransomware.");
    var facts = [lede.join(" ")];
    (function () {
      function topOf(list, key, days) { var c = {}; list.filter(function (n) { return now - new Date(n.d) < days * 864e5; }).forEach(function (n) { (n[key] || []).forEach(function (x) { c[x] = (c[x] || 0) + 1; }); }); var k = Object.keys(c).sort(function (a, b) { return c[b] - c[a]; })[0]; return k ? [k, c[k]] : null; }
      var ac = topOf(items, "a", 1) || topOf(items, "a", 3), cv = topOf(items, "c", 1) || topOf(items, "c", 3), co = topOf(items, "co", 7), ind = topOf(items, "in", 3);
      if (ac && IDX.actor[ac[0]]) facts.push(esc(IDX.actor[ac[0]].name) + " appears in " + ac[1] + (ac[1] === 1 ? " story" : " stories") + " over the last day or two.");
      if (cv) facts.push(esc(cv[0]) + " is the most mentioned CVE in the newest stories (" + cv[1] + " mentions)" + (IDX.kev[cv[0]] ? ", and CISA lists it as exploited." : "."));
      var nk = D.kev.filter(function (k) { return k.days != null; }).sort(function (a, b) { return a.days - b.days; })[0];
      if (nk) facts.push("The newest entry on CISA's exploited list is " + esc(nk.id) + " (" + esc(nk.vendor + " " + nk.product) + "), added " + (nk.days === 0 ? "today" : nk.days + (nk.days === 1 ? " day" : " days") + " ago") + ".");
      if (co) facts.push(esc(co[0]) + " is named in the most stories this week (" + co[1] + ").");
      if (ind) facts.push(esc(ind[0]) + " is the industry most named in stories over the last three days.");
      facts.push(fmt(n24) + (n24 === 1 ? " story was" : " stories were") + " published in the last 24 hours across " + ((s.news_sources || []).filter(function (x) { return x.ok; }).length || "our") + " sources.");
    })();
    var date = new Date().toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", year: "numeric" });

    var blips = [];
    items.slice(0, 40).forEach(function (n, i) { var h = hash(n.id); blips.push({ a: h * 6.283, r: Math.min(1, .3 * hash(n.id + "r") + .7 * (now - new Date(n.d)) / (7 * 864e5)), color: GCOL[(IDX.src[n.s] || {}).group] || "#ff2e3f", tip: n.t + " (" + ((IDX.src[n.s] || {}).name || n.s) + ")", n: n }); });
    D.kev.filter(function (k) { return k.days != null && k.days <= 14; }).slice(0, 36).forEach(function (k) { blips.push({ a: hash(k.id) * 6.283, r: Math.min(1, .3 * hash(k.id + "r") + .7 * k.days / 14), color: k.ransom ? "#ff2e3f" : "#ff7ab6", tip: k.id + ": " + (k.name || k.vendor) + " (exploited, added " + k.added + ")", k: k }); });

    if (window.__ledeT) clearInterval(window.__ledeT);
    var li = Math.floor(Date.now() / 6e4) % facts.length;
    window.__ledeT = setInterval(function () { var el = document.getElementById("lede"); if (!el) { clearInterval(window.__ledeT); return; } li = (li + 1) % facts.length; el.style.opacity = 0; setTimeout(function () { el.innerHTML = facts[li]; el.style.opacity = 1; }, 350); }, 9000);
    var spark = (s.kev_by_month || []).map(function (m) { return m[1]; });
    var npd = (s.news_per_day || []).map(function (m) { return m[1]; });
    var cov = Math.round(100 * s.counts.techniques_with_hunt / s.counts.techniques);
    var latestKev = D.kev.filter(function (k) { return k.days != null; }).sort(function (a, b) { return a.days - b.days || b.prio - a.prio; }).slice(0, 7);

    view.innerHTML =
      '<section class="hero"><div>' +
      "<h1><em>" + fmt(fresh7) + "</em> newly exploited " + (fresh7 === 1 ? "vulnerability" : "vulnerabilities") + " this week, and " + fmt(n24) + " stories in the last day.</h1>" +
      '<p class="lede" id="lede">' + facts[Math.floor(Date.now() / 6e4) % facts.length] + '</p><div class="row"><a class="btn pri" href="#/feed">Open the threat feed</a><a class="btn" href="#/vulns">See what to patch first</a><a class="btn" href="#/actors">Browse threat actors</a></div><div class="ticker" id="ticker"></div></div>' +
      '<div class="radar-wrap"><canvas id="radar" aria-label="Radar of the newest stories and exploited vulnerabilities. Click a dot to open it."></canvas><div class="radar-cap">Last 7 days. Closer to the centre is newer. Click a dot to open it.</div></div></section>' +

      '<div class="kpis">' +
      kpi("#/vulns", fmt(fresh30.length), "exploited vulnerabilities in 30 days", C.spark(spark, "#ff2e3f")) +
      kpi("#/feed", fmt(n24), "stories in the last 24 hours", C.spark(npd, "#ff2e3f")) +
      kpi("#/iocs", fmt(s.counts.iocs), "scored indicators", C.spark([3, 5, 4, 7, 6, 9, 8, 10], "#3f8cff")) +
      kpi("#/actors", fmt(s.counts.actors), "threat actors with reports", "") +
      kpi("#/hunts", fmt(s.counts.rules || ((D.community.totals || {}).sigma_rules + (D.community.totals || {}).sentinel_rules + s.counts.hunt_templates)), "detection rules indexed", "") + "</div>" +

      '<div class="grid g21 mt"><div class="card"><header><h2>Top stories</h2><a href="#/feed">All stories</a></header>' +
      (top ? '<div class="story-lead"><div class="st-m">' + srcBadge(top.s) + "<span>" + esc((IDX.src[top.s] || {}).name || top.s) + "</span><span>" + ago(top.d) + '</span></div><h3><a href="' + esc(safeUrl(top.u)) + '" target="_blank" rel="noopener noreferrer">' + esc(top.t) + "</a></h3>" + (top.x ? '<p class="muted">' + esc(top.x) + "</p>" : "") + "</div>" : "") +
      items.filter(function (n) { return n !== top; }).slice(0, 7).map(function (n) { return story(n); }).join("") + "</div>" +

      '<div class="grid" style="align-content:start"><div class="card"><header><h2>Trending actors</h2><a href="#/actors">All actors</a></header>' +
      ((s.trending_actors || []).length ? C.bars(s.trending_actors.map(function (a) { return { label: a.name, value: a.n, href: "#/actors/" + a.id, color: "#3f8cff", tip: a.name + ": " + a.n + " mentions in two weeks" }; })) : '<div class="empty">No named actors in the news yet.</div>') + "</div>" +
      '<div class="card"><header><h2>Trending CVEs</h2><a href="#/vulns">All</a></header>' +
      ((s.trending_cves || []).length ? (s.trending_cves.slice(0, 6).map(function (c) { return '<a class="rule" href="#/vulns/' + esc(c.id) + '"><span class="mono" style="color:var(--y)">' + esc(c.id) + "</span><b>" + esc(c.name || c.vendor || "") + "</b><small>" + c.n + " mentions" + (c.kev ? " · exploited" : "") + "</small></a>"; }).join("")) : '<div class="empty">No CVEs mentioned yet.</div>') + "</div></div></div>" +

      '<div class="grid g3 mt">' +
      '<div class="card"><header><h2>Story volume</h2><span class="muted">per day, 14 days</span></header>' + C.area(s.news_per_day || [], { color: "#ff2e3f", unit: "stories", label: "Stories per day", fmtX: function (d) { return d.slice(5); } }) + "</div>" +
      '<div class="card"><header><h2>Exploited vulnerabilities added</h2><span class="muted">per month</span></header>' + C.columns(s.kev_by_month || [], { color: "#ff2e3f", unit: "added", label: "Exploited vulnerabilities per month", fmtX: function (d) { return d.slice(2); } }) + "</div>" +
      '<div class="card"><header><h2>What gets exploited</h2><a href="#/vulns">Open</a></header>' + C.donut((s.kev_types || []).map(function (t, i) { return { label: t[0], value: t[1] }; }), { size: 170, center: { big: fmt(s.counts.kev), small: "exploited" }, label: "Exploited vulnerabilities by type" }) + "</div></div>" +

      '<div class="grid g3 mt">' +
      '<div class="card"><header><h2>Who attackers target</h2><span class="muted">actors per industry</span></header>' + C.bars((s.actor_industries || []).slice(0, 8).map(function (x, i) { return { label: x[0], value: x[1], color: PAL[i % 4], tip: x[1] + " tracked actors mention " + x[0].toLowerCase() }; })) + "</div>" +
      '<div class="card"><header><h2>Where actors are attributed</h2><span class="muted">per MITRE text</span></header>' + C.donut((s.actor_origins || []).map(function (x) { return { label: x[0], value: x[1] }; }), { size: 170, center: { big: fmt((s.actor_origins || []).reduce(function (a, b) { return a + b[1]; }, 0)), small: "attributed" }, label: "Actor origins" }) + "</div>" +
      '<div class="card"><header><h2>Why they attack</h2><span class="muted">stated motive</span></header>' + C.donut((s.actor_motives || []).map(function (x) { return { label: x[0], value: x[1] }; }), { size: 170, center: { big: fmt((s.actor_motives || []).reduce(function (a, b) { return a + b[1]; }, 0)), small: "profiles" }, label: "Actor motives" }) + "</div></div>" +

      '<div class="grid g21 mt"><div class="card"><header><h2>Freshly exploited</h2><a href="#/vulns">Patch list</a></header><div class="tbl-wrap" style="border:0;background:none"><table><thead><tr><th>CVE</th><th>Product</th><th>Added</th><th>Priority</th></tr></thead><tbody>' +
      latestKev.map(function (k) { return '<tr data-go="#/vulns/' + esc(k.id) + '"><td class="mono">' + esc(k.id) + "</td><td>" + esc(k.vendor) + " " + esc(k.product) + (k.ransom ? ' <span class="pill red">ransomware</span>' : "") + "</td><td>" + esc(k.added) + '</td><td><span class="prio" style="background:' + prioCol(k.prio) + '">' + k.prio + "</span></td></tr>"; }).join("") + "</tbody></table></div></div>" +
      '<div class="card"><header><h2>Detection coverage</h2><a href="#/hunts">Hunt library</a></header><div class="cover">' + C.ring(cov, "ATT&CK techniques with a starter hunt", "#3ddc97") +
      '<div class="muted" style="font-size:13.5px">' + fmt(s.counts.techniques_with_hunt) + " of " + fmt(s.counts.techniques) + " ATT&amp;CK techniques have a KQL or YARA-L starter. " + fmt((D.community.totals || {}).sigma_rules) + " Sigma and " + fmt((D.community.totals || {}).sentinel_rules) + " Sentinel rules are indexed beside them.</div></div>" +
      '<div style="margin-top:16px"><h3 style="margin-bottom:8px">Most used techniques</h3>' + C.bars((s.top_techniques || []).slice(0, 6).map(function (t) { return { label: t.id + " " + t.name, value: t.actors, href: "#/hunts/" + t.id, color: "#3ddc97", tip: t.name + ": used by " + t.actors + " actors" }; })) + "</div></div></div>";

    var cv = $("#radar");
    C.radar(cv, blips, function (b) { if (b.n) window.open(safeUrl(b.n.u), "_blank", "noopener"); else if (b.k) vulnDrawer(b.k.id); });
  }
  function kpi(h, big, label, sp) { return '<a class="kpi" href="' + h + '"><b>' + big + "</b><span>" + esc(label) + "</span>" + sp + "</a>"; }
  function hash(str) { var h = 2166136261; for (var i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); } return ((h >>> 0) % 10000) / 10000; }

  /* ---------- FEED ---------- */
  /* Topics: a story can be about more than one. Read from the headline and excerpt, so they can be wrong. */
  var TOPICS = [
    ["Vulnerabilities", /cve-\d|vulnerabilit|zero[- ]day|0-day|exploit|patch|\brce\b|remote code execution|privilege escalation|security flaw|\bflaw\b|security update|advisory/],
    ["Malware", /malware|trojan|backdoor|botnet|infostealer|stealer|\bloader\b|\brat\b|spyware|rootkit|\bworm\b|wiper|\bmalicious (app|file|package)|banking trojan|payload/],
    ["Ransomware", /ransomware|ransom |extortion|leak site|lockbit|akira|qilin|play ransomware|encrypt(s|ed) (files|systems)/],
    ["Phishing and fraud", /phish|scam|fraud|smishing|vishing|business email compromise|\bbec\b|social engineering|fake (app|site|website|login)|credential (theft|harvest)/],
    ["Data breaches", /data breach|\bbreach|leaked|\bleak\b|exposed (data|database|records)|stolen data|records (stolen|exposed)|data theft|hacked/],
    ["State backed attacks", /\bapt\b|state[- ]sponsored|state[- ]backed|nation[- ]state|espionage|china[- ]nexus|russia[- ]linked|north korea|iran(ian)?[- ]|lazarus|cyber ?espionage/],
    ["Supply chain", /supply chain|\bnpm\b|pypi|\bpackage(s)?\b.*(malicious|compromis)|dependency|open[- ]source (package|library)|github action|software update (hijack|compromis)/]
  ];
  function topicsOf(n) {
    if (n._tp) return n._tp;
    var t = ((n.t || "") + " " + (n.x || "") + " " + (n.c || []).join(" ")).toLowerCase(), out = [];
    TOPICS.forEach(function (r) { if (r[1].test(t)) out.push(r[0]); });
    if ((n.a || []).length && out.indexOf("State backed attacks") < 0 && !out.length) out.push("State backed attacks");
    return (n._tp = out);
  }
  var MAIN_SRC = ["thn", "bleeping", "krebs", "darkreading", "securityweek", "cisa"];
  /* Watchlist: words you care about (an actor, a vendor, a product, a CVE). Stored in this browser only. */
  function wlGet() { try { var a = JSON.parse(localStorage.getItem("kryptik_names") || "[]"); return Array.isArray(a) ? a.filter(function (x) { return typeof x === "string" && x; }).slice(0, 30) : []; } catch (e) { return []; } }
  function wlSet(a) { try { localStorage.setItem("kryptik_names", JSON.stringify(a.slice(0, 30))); } catch (e) { } }
  function wlHit(text, terms) { var t = String(text || "").toLowerCase(); for (var i = 0; i < terms.length; i++) if (t.indexOf(terms[i].toLowerCase()) >= 0) return terms[i]; return ""; }
  function wlStory(n, terms) { return wlHit((n.t || "") + " " + (n.x || "") + " " + (n.c || []).join(" ") + " " + (n.a || []).join(" "), terms); }

  /* ---------- REPORTED INCIDENTS: the live ledger, kept in the Threat feed so there is one list ---------- */
  function feedTabs(on) { return '<div class="feedtabs"><a href="#/feed" class="' + (on === "feed" ? "on" : "") + '">Stories</a><a href="#/feed/incidents" class="' + (on === "inc" ? "on" : "") + '">Reported incidents</a></div>'; }
  var INC_ST = [["all", "All"], ["victim", "Confirmed by the victim"], ["agency", "Published by an agency or regulator"], ["claim", "Claimed, not confirmed"], ["press", "Reported by the press or a security firm"]];
  function incKey(r) { var t = (r.st && r.st[1]) || ""; if (r.st[0] === "cl") return "claim"; if ((r.k || []).indexOf("filing") >= 0 || /agency|regulator/i.test(t) || r.by === "Governments") return "agency"; if (/confirmed by the victim/i.test(t)) return "victim"; return "press"; }
  function incAgo(iso) { var t = new Date(iso).getTime(); if (isNaN(t)) return ""; var m = Math.max(0, Math.round((Date.now() - t) / 6e4)); return m < 60 ? Math.max(1, m) + " min ago" : m < 1440 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " d ago"; }
  function incidents() {
    var st = { s: "all", cc: "", k: "", q: "", n: 40 }, KL = { ransom: "Ransomware", supplier: "Supplier breach", ddos: "Denial of service", skim: "Web skimming", phish: "Phishing", ai: "AI-agent attack", filing: "Breach notice", breach: "Data breach or leak", malware: "Malware", outage: "Outage", hacktivism: "Hacktivism", aisys: "Attack on an AI system", state: "State-linked activity", attack: "Cyber attack" };
    var cn = function (c) { try { return new Intl.DisplayNames(["en"], { type: "region" }).of(c); } catch (e) { return c; } };
    view.innerHTML = feedTabs("inc") + '<div class="ph"><h1>Reported incidents</h1><p>Breaches, attacks and outages reported worldwide, newest first. Every one says who reported it, how sure it is, and links to its source. This is what is reported, not everything that happens. <a href="#/map">See them on the map</a>.</p></div><div class="filters mt"><input type="search" id="i-q" placeholder="Filter incidents"><select id="i-cc"><option value="">Any country</option></select><select id="i-k"><option value="">Any kind</option></select></div><div id="i-p" class="pills"></div><div id="i-l"><p class="muted">Loading the incidents.</p></div><button class="btn" id="i-more" style="display:none">Show more</button>';
    fetch("data/threatmap.json", { cache: "no-cache" }).then(function (r) { return r.json(); }).then(function (tm) {
      var all = (tm.reports || []).slice().sort(function (a, b) { return String(b.d).localeCompare(String(a.d)); }), ccs = {}, ks = {};
      all.forEach(function (r) { (r.cc || []).forEach(function (c) { ccs[c] = 1; }); (r.k || []).forEach(function (k) { if (KL[k]) ks[k] = 1; }); });
      $("#i-cc").innerHTML += Object.keys(ccs).sort(function (a, b) { return cn(a).localeCompare(cn(b)); }).map(function (c) { return '<option value="' + c + '">' + esc(cn(c)) + "</option>"; }).join("");
      $("#i-k").innerHTML += Object.keys(ks).map(function (k) { return '<option value="' + k + '">' + esc(KL[k]) + "</option>"; }).join("");
      function base() { var q = st.q.toLowerCase(); return all.filter(function (r) { return (!st.cc || (r.cc || []).indexOf(st.cc) >= 0) && (!st.k || (r.k || []).indexOf(st.k) >= 0) && (!q || (r.t + " " + r.s).toLowerCase().indexOf(q) >= 0); }); }
      function draw() {
        var b = base(), cnt = { all: b.length, victim: 0, agency: 0, claim: 0, press: 0 }; b.forEach(function (r) { cnt[incKey(r)]++; });
        var l = st.s === "all" ? b : b.filter(function (r) { return incKey(r) === st.s; });
        $("#i-p").innerHTML = INC_ST.map(function (s) { return '<button class="pill' + (st.s === s[0] ? " on" : "") + '" data-is="' + s[0] + '">' + s[1] + " " + fmt(cnt[s[0]]) + "</button>"; }).join("");
        $("#i-l").innerHTML = l.slice(0, st.n).map(function (r) {
          var k = (r.k || []).filter(function (x) { return KL[x]; })[0], c = (r.cc || [])[0], outs = 1 + (r.al || []).length;
          return '<a class="inc" href="' + esc(/^https?:/.test(r.u) ? r.u : "#") + '" target="_blank" rel="noopener noreferrer"><span class="t">' + esc(incAgo(r.d)) + '</span><span class="cn">' + esc(c ? cn(c) : (r.rg ? "Region: " + r.rg : "Country not stated")) + '</span><span class="m"><b>' + esc(r.t) + "</b><small>" + esc((k ? KL[k] + " . " : "") + r.ind) + (r.x ? " . " + esc(r.x.slice(0, 160)) : "") + '</small></span><span class="s"><span class="pill ' + (r.st[0] === "cl" ? "amb" : r.st[0] === "ok" ? "grn" : "") + '">' + esc(r.st[1]) + "</span>" + (outs >= 3 ? ' <span class="pill grn">&#10003; ' + outs + " outlets</span>" : "") + '</span><span class="src">' + esc(r.s) + "</span></a>";
        }).join("") || '<div class="empty">No incidents match. Clear a filter.</div>';
        $("#i-more").style.display = l.length > st.n ? "" : "none";
      }
      draw();
      $("#i-q").oninput = function () { st.q = this.value; st.n = 40; draw(); };
      $("#i-cc").onchange = function () { st.cc = this.value; st.n = 40; draw(); };
      $("#i-k").onchange = function () { st.k = this.value; st.n = 40; draw(); };
      $("#i-more").onclick = function () { st.n += 40; draw(); };
      view.onclick = function (e) { var b = e.target.closest("[data-is]"); if (b) { st.s = b.dataset.is; st.n = 40; draw(); } };
      var m = /cc=([A-Z]{2})/.exec(location.hash); if (m) { st.cc = m[1]; $("#i-cc").value = m[1]; draw(); }
    }).catch(function () { $("#i-l").innerHTML = '<div class="empty">The incident list could not be loaded.</div>'; });
  }

  function dtOk(n, dt) {
    if (dt === "all") return true;
    var t = new Date(n.d).getTime(), d0 = new Date(), day = 864e5; d0.setHours(0, 0, 0, 0); d0 = d0.getTime();
    return dt === "0" ? t >= d0 : dt === "1" ? t >= d0 - day && t < d0 : dt === "2" ? t >= d0 - 2 * day && t < d0 - day : t >= Date.now() - 7 * day;
  }
  function fcard(n) {
    var m = IDX.src[n.s] || {}, chips = [(n.co || [])[0], (n["in"] || [])[0], topicsOf(n)[0]].filter(Boolean).map(function (x) { return '<span class="pill">' + esc(x) + "</span>"; }).join("") + n.c.slice(0, 2).map(function (c) { return '<span class="pill red">' + esc(c) + "</span>"; }).join("");
    return '<div class="actor fcard" role="button" tabindex="0" data-fn="' + esc(n.id) + '"><div class="fm">' + srcBadge(n.s) + '<span class="fsrc">' + esc(m.name || n.s) + "</span></div><h3>" + esc(n.t) + "</h3>" + (n.x ? "<p>" + esc(n.x) + "</p>" : "") + '<div class="tags">' + chips + '</div><div class="ftime" data-ago="' + esc(n.d) + '">' + ago(n.d) + "</div></div>";
  }
  var TMC = null;
  var TOPIC_HELP = {
    "Vulnerabilities": ["A flaw in software that attackers can use. The risk is highest when it is already being exploited or is reachable from the internet.", "Check whether you run the affected product and version. Apply the vendor's fix or mitigation, put the service behind a VPN or allow list if you cannot patch, and look in your logs for the exploit pattern."],
    "Malware": ["Malicious software that steals data, gives attackers remote control, or damages systems.", "Block the file types and sites involved, keep endpoint protection and patches current, and hunt for the indicators named by the researchers. If a machine is infected, isolate it and change the passwords used on it."],
    "Ransomware": ["Attackers encrypt systems or steal data and demand payment, often threatening to publish what they took.", "Keep offline, tested backups, require multi-factor sign-in on remote access, patch internet-facing systems first, and rehearse who decides what in an incident. Do not pay before getting advice."],
    "Phishing and fraud": ["Messages, sites or calls that trick people into giving up passwords, money or access.", "Use phishing-resistant sign-in (passkeys or security keys), filter and report suspicious messages, and check for new mailbox rules and unusual sign-ins after a click."],
    "Data breaches": ["Personal or company data was exposed or stolen. People can then face fraud, phishing and account takeover.", "If you are affected: change reused passwords, turn on multi-factor sign-in, watch bank and email activity, and read the organisation's notice for what was taken. If you run systems: encrypt and limit stored data, and review who can export it."],
    "State backed attacks": ["Activity linked to a government or its contractors, usually quiet, patient and aimed at secrets, infrastructure or influence.", "Patch exposed devices first, segment critical networks, keep long log history, and compare your logs with the techniques listed for the group."],
    "Supply chain": ["An attack through a supplier, package or software update that many organisations trust.", "List the suppliers and packages you rely on, pin versions, verify updates, rotate shared keys and secrets, and review recent installs or updates from the named source."]
  };
  function feedDrawer(n) {
    var m = IDX.src[n.s] || {}, srcName = m.name || n.s, topics = topicsOf(n);
    var chips = [].concat(n.co || [], n["in"] || [], topics).map(function (x) { return '<span class="pill">' + esc(x) + "</span>"; }).join("");
    var h = "<h2>" + esc(n.t) + '</h2><p class="muted">' + esc(srcName) + " &middot; " + esc(new Date(n.d).toLocaleString()) + " &middot; <span data-ago=\"" + esc(n.d) + '">' + ago(n.d) + '</span></p><div class="tags" style="margin:8px 0">' + chips + "</div>";
    h += '<div class="mini2">What is happening</div>' + (n.x ? "<p>" + esc(n.x) + "</p>" : '<p class="muted">The feed gave no summary for this story. The headline above is what was reported.</p>');
    var tp = (topics[0] && TOPIC_HELP[topics[0]]) || ["A security story from " + srcName + ". It did not match one of our topics, so read the full story for what happened and who is affected.", "As a baseline: apply updates quickly, use multi-factor sign-in, keep tested offline backups, and check the vendor or organisation named for its own notice."];
    if (tp) h += '<div class="mini2">Why it matters</div><p>' + esc(tp[0]) + '</p><div class="mini2">What to do</div><p>' + esc(tp[1]) + '</p><p class="muted" style="font-size:12.5px">General guidance for this kind of story. It is not taken from this report.</p>';
    n.c.forEach(function (c) {
      var k = IDX.kev[c];
      h += '<div class="mini2">' + esc(c) + "</div>" + (k ? "<p><b>" + esc(k.vendor + " " + k.product) + ".</b> " + esc(k.name || "") + ". On CISA's exploited list since " + esc(k.added) + (k.ransom ? ", with known ransomware use" : "") + ".</p><p><b>CISA's required action:</b> " + esc(k.action || "") + '</p><p><a href="#/vulns/' + esc(c) + '">Open the full fix plan and timeline</a></p>' : '<p class="muted">Not on CISA\'s exploited list at the time of the last build.</p><p><a href="#/vulns/' + esc(c) + '">Open the vulnerability page</a></p>');
    });
    n.a.forEach(function (a) { var ac = IDX.actor[a]; if (ac) h += '<div class="mini2">' + esc(ac.name) + "</div><p>" + esc(String(ac.desc || "").replace(/^"/, "").slice(0, 380)) + (String(ac.desc || "").length > 380 ? "&hellip;" : "") + '</p><p><a href="#/actors/' + esc(a) + '">Open the full threat report</a></p>'; });
    var rel = ((D.news && D.news.items) || []).filter(function (x) { return x.id !== n.id && (now0() - new Date(x.d)) < 7 * 864e5 && (x.c.some(function (c) { return n.c.indexOf(c) >= 0; }) || x.a.some(function (a) { return n.a.indexOf(a) >= 0; }) || (topics[0] && (n.co || [])[0] && topicsOf(x)[0] === topics[0] && (x.co || [])[0] === (n.co || [])[0])); }).slice(0, 4);
    if (rel.length) h += '<div class="mini2">Related stories this week</div><div class="rules">' + rel.map(function (x) { return '<button class="rule" type="button" data-fn="' + esc(x.id) + '" style="text-align:left;width:100%"><b>' + esc(x.t) + '</b><span class="muted">' + esc((IDX.src[x.s] || {}).name || x.s) + " &middot; " + ago(x.d) + "</span></button>"; }).join("") + "</div>";
    h += '<div id="fd-more"></div><p style="margin-top:16px"><a class="btn pri" href="' + esc(safeUrl(n.u)) + '" target="_blank" rel="noopener noreferrer">Read the full story at ' + esc(srcName) + "</a></p>";
    openDrawer(h);
    $("#drawer-body").onclick = function (e) { var c = e.target.closest("[data-fn]"); if (!c) return; var x = ((D.news && D.news.items) || []).filter(function (i) { return i.id === c.dataset.fn; })[0]; if (x) feedDrawer(x); };
    (TMC ? Promise.resolve(TMC) : fetch("data/threatmap.json", { cache: "no-cache" }).then(function (r) { return r.json(); }).then(function (j) { return (TMC = j); })).then(function (tm) {
      var key = function (s) { return String(s).toLowerCase().replace(/[^a-z0-9]+/g, " ").trim().slice(0, 60); }, r = (tm.reports || []).filter(function (x) { return x.u === n.u || key(x.t) === key(n.t); })[0], el = $("#fd-more");
      if (!r || !el) return;
      var out = '<div class="mini2">How KRYPTIK reads it</div><p><span class="pill ' + (r.st[0] === "cl" ? "amb" : r.st[0] === "ok" ? "grn" : "") + '">' + esc(r.st[1]) + "</span>" + (((r.al || []).length >= 2) ? ' <span class="pill grn">&#10003; Reported by ' + (1 + r.al.length) + " outlets</span>" : "") + "</p>";
      if (r.x && r.x.length > (n.x || "").length) out += '<div class="mini2">What the article says</div><p>' + esc(r.x) + "</p>";
      if ((r.al || []).length) out += '<p class="muted">Also reported by ' + esc(r.al.join(", ")) + ".</p>";
      el.innerHTML = out;
    }).catch(function () { });
  }
  function now0() { return Date.now(); }
  function feed() {
    var items = D.news.items || [], st = { g: "all", dt: "all", s: "all", q: "", n: 40, co: "", ind: "", tp: "" };
    function topicOpts() { var c = {}; items.forEach(function (n) { topicsOf(n).forEach(function (x) { c[x] = (c[x] || 0) + 1; }); }); return TOPICS.filter(function (t) { return c[t[0]]; }).map(function (t) { return '<option value="' + esc(t[0]) + '">' + esc(t[0]) + " (" + c[t[0]] + ")</option>"; }).join(""); }
    function opts(key) { var c = {}; items.forEach(function (n) { (n[key] || []).forEach(function (x) { c[x] = (c[x] || 0) + 1; }); }); return Object.keys(c).sort(function (x, y) { return c[y] - c[x]; }).map(function (x) { return '<option value="' + esc(x) + '">' + esc(x) + " (" + c[x] + ")</option>"; }).join(""); }
    view.innerHTML = feedTabs("feed") + '<div class="ph"><h1>Threat feed</h1><p>One stream from news sites, vendor research and government advisories. Headlines and short excerpts only. Every story opens at its publisher. Refreshed every hour.</p></div>' +
      '<div class="filters mt"><input type="search" id="f-q" placeholder="Filter stories"><select id="f-co"><option value="">Any country</option>' + opts("co") + '</select><select id="f-in"><option value="">Any industry</option>' + opts("in") + '</select><select id="f-tp" aria-label="Topic"><option value="">Any topic</option>' + topicOpts() + '</select><span id="f-g" class="tags"></span></div><div class="tags" id="f-s" style="margin-bottom:14px"></div><div class="grid g3" id="f-list"></div><div class="pager"><button class="btn" id="f-more">Show more</button></div>';
    function draw() {
      var DT = [["all", "All dates"], ["0", "Today"], ["1", "Yesterday"], ["2", "2 days ago"], ["7", "Last 7 days"]];
      $("#f-g").innerHTML = DT.map(function (g) { return '<button class="pill' + (st.dt === g[0] ? " on" : "") + '" data-dt="' + g[0] + '">' + g[1] + "</button>"; }).join("");
      var srcs = (D.news.sources || []).filter(function (s) { return s.count && (st.g === "all" || s.group === st.g); });
      var main = srcs.filter(function (x) { return MAIN_SRC.indexOf(x.id) >= 0; }), rest = srcs.filter(function (x) { return MAIN_SRC.indexOf(x.id) < 0; }), inRest = rest.some(function (x) { return x.id === st.s; });
      var byG = {}; rest.forEach(function (x) { (byG[x.group || "Other"] = byG[x.group || "Other"] || []).push(x); });
      $("#f-s").innerHTML = '<button class="pill' + (st.s === "all" ? " on" : "") + '" data-s="all">All sources</button>' + main.map(function (x) { return '<button class="pill' + (st.s === x.id ? " on" : "") + '" data-s="' + x.id + '">' + esc(x.name) + " " + x.count + "</button>"; }).join("") +
        (rest.length ? '<select id="f-more-src" class="pill' + (inRest ? " on" : "") + '" aria-label="More sources"><option value="">More sources (' + rest.length + ")</option>" + Object.keys(byG).map(function (g) { return '<optgroup label="' + esc(g) + '">' + byG[g].map(function (x) { return '<option value="' + x.id + '"' + (st.s === x.id ? " selected" : "") + ">" + esc(x.name) + " (" + x.count + ")</option>"; }).join("") + "</optgroup>"; }).join("") + "</select>" : "");
      var q = st.q.toLowerCase();
      var list = items.filter(function (n) { var m = IDX.src[n.s] || {}; return dtOk(n, st.dt) && (st.s === "all" || n.s === st.s) && (!st.co || (n.co || []).indexOf(st.co) >= 0) && (!st.ind || (n["in"] || []).indexOf(st.ind) >= 0) && (!st.tp || topicsOf(n).indexOf(st.tp) >= 0) && (!q || (n.t + " " + n.x + " " + n.c.join(" ")).toLowerCase().indexOf(q) >= 0); });
      $("#f-list").innerHTML = list.slice(0, st.n).map(fcard).join("") || '<div class="empty">No stories match. Clear the filter to see everything.</div>';
      $("#f-more").style.display = list.length > st.n ? "" : "none";
    }
    draw();
    $("#f-q").oninput = function () { st.q = this.value; st.n = 40; draw(); };
    $("#f-co").onchange = function () { st.co = this.value; st.n = 40; draw(); };
    $("#f-in").onchange = function () { st.ind = this.value; st.n = 40; draw(); };
    $("#f-tp").onchange = function () { st.tp = this.value; st.n = 40; draw(); };
    view.onchange = function (e) { if (e.target.id === "f-more-src") { st.s = e.target.value || "all"; st.n = 40; draw(); } };
    $("#f-more").onclick = function () { st.n += 40; draw(); };
    view.onclick = function (e) { var c = e.target.closest("[data-fn]"); if (c) { var n = items.filter(function (x) { return x.id === c.dataset.fn; })[0]; if (n) feedDrawer(n); return; } var b = e.target.closest("[data-dt],[data-s]"); if (!b) return; if (b.dataset.dt !== undefined) st.dt = b.dataset.dt; else st.s = b.dataset.s; st.n = 40; draw(); };
    view.onkeydown = function (e) { if (e.key === "Enter" || e.key === " ") { var c = e.target.closest("[data-fn]"); if (c) { e.preventDefault(); c.click(); } } };
  }

  /* ---------- ACTORS ---------- */
  function actors() {
    var list = D.actors, st = { q: "", o: "", i: "", m: "", sort: "tech", n: 60 };
    var origins = uniq(list.map(function (a) { return a.origin; })), inds = uniq([].concat.apply([], list.map(function (a) { return a.industries.map(function (x) { return x[0]; }); })));
    view.innerHTML = '<div class="ph"><h1>Threat actors</h1><p>' + fmt(list.length) + ' intrusion sets from MITRE ATT&amp;CK, each with a report: who they target, the CVEs and tools tied to them, campaigns, and ready hunts. Industries and origin are read from the MITRE descriptions.</p></div>' +
      '<div class="filters"><input type="search" id="a-q" placeholder="Search name or alias"><select id="a-o"><option value="">Any origin</option>' + origins.map(function (o) { return "<option>" + esc(o) + "</option>"; }).join("") + '</select><select id="a-i"><option value="">Any industry</option>' + inds.map(function (o) { return "<option>" + esc(o) + "</option>"; }).join("") + '</select><select id="a-m"><option value="">Any motive</option><option>Espionage</option><option>Financial gain</option><option>Destruction</option><option>Hacktivism</option></select><select id="a-s"><option value="tech">Most techniques</option><option value="news">Most in the news</option><option value="recent">Recently updated</option><option value="name">Name</option></select><span class="muted" id="a-c"></span></div><div class="grid g3" id="a-grid"></div><div class="pager"><button class="btn" id="a-more">Show more</button></div>';
    function draw() {
      var q = st.q.toLowerCase();
      var l = list.filter(function (a) { return (!q || (a.name + " " + a.aliases.join(" ")).toLowerCase().indexOf(q) >= 0) && (!st.o || a.origin === st.o) && (!st.i || a.industries.some(function (x) { return x[0] === st.i; })) && (!st.m || a.motives.indexOf(st.m) >= 0); });
      l = l.slice().sort(function (a, b) { return st.sort === "name" ? a.name.localeCompare(b.name) : st.sort === "recent" ? b.modified.localeCompare(a.modified) : st.sort === "news" ? (IDX.actorNews[b.id] || []).length - (IDX.actorNews[a.id] || []).length || b.techniques.length - a.techniques.length : b.techniques.length - a.techniques.length; });
      $("#a-c").textContent = fmt(l.length) + " actors";
      $("#a-grid").innerHTML = l.slice(0, st.n).map(function (a) {
        var nn = (IDX.actorNews[a.id] || []).length;
        return '<a class="actor" href="#/actors/' + a.id + '"><h3>' + esc(a.name) + '</h3><div class="al">' + esc(a.aliases.slice(0, 4).join(" · ") || "No known aliases") + "</div><p>" + esc(a.desc.replace(/^"/, "")) + '</p><div class="tags">' + (a.origin ? pill(a.origin, "yel") : "") + a.motives.map(function (m) { return pill(m, "pnk"); }).join("") + a.industries.slice(0, 2).map(function (x) { return pill(x[0]); }).join("") + '</div><div class="ft"><span><b>' + a.techniques.length + "</b> techniques</span><span><b>" + a.software.length + "</b> tools</span><span><b>" + a.cves.length + "</b> CVEs</span>" + (nn ? '<span style="color:var(--b)"><b>' + nn + "</b> in news</span>" : "") + "</div></a>";
      }).join("") || '<div class="empty">No actors match those filters.</div>';
      $("#a-more").style.display = l.length > st.n ? "" : "none";
    }
    draw();
    function bind(id, k) { $(id).oninput = $(id).onchange = function () { st[k] = this.value; st.n = 60; draw(); }; }
    bind("#a-q", "q"); bind("#a-o", "o"); bind("#a-i", "i"); bind("#a-m", "m"); bind("#a-s", "sort");
    $("#a-more").onclick = function () { st.n += 60; draw(); };
  }
  function uniq(a) { return a.filter(function (x, i) { return x && a.indexOf(x) === i; }).sort(); }

  function actorPage(id) {
    var a = IDX.actor[id]; if (!a) { view.innerHTML = '<div class="empty">That actor is not in the data. <a href="#/actors" style="color:var(--y)">Back to actors</a></div>'; return; }
    var byTac = {}; a.techniques.forEach(function (tid) { var t = IDX.tech[tid]; if (!t) return; (t.tactics.length ? t.tactics : ["other"]).forEach(function (tac) { (byTac[tac] = byTac[tac] || []).push(t); }); });
    var tacs = D.summary.tactic_order.filter(function (t) { return byTac[t]; });
    var covered = a.techniques.filter(function (t) { var x = IDX.tech[t]; return x && x.hunt; }).length, cov = a.techniques.length ? covered / a.techniques.length * 100 : 0;
    var rules = 0; a.techniques.forEach(function (t) { rules += ruleCount(t); });
    var news = IDX.actorNews[id] || [];
    var maxInd = Math.max.apply(null, a.industries.map(function (x) { return x[1]; }).concat([1]));
    view.innerHTML = '<a class="crumb" href="#/actors">Threat actors</a><div class="rep-head"><div><h1>' + esc(a.name) + '</h1><div class="muted" style="margin:6px 0 12px">' + esc(a.aliases.join(" · ")) + '</div><div class="tags">' + (a.origin ? pill("Attributed: " + a.origin, "yel") : "") + a.motives.map(function (m) { return pill(m, "pnk"); }).join("") + pill(a.techniques.length + " techniques", "blu") + pill(a.software.length + " tools", "blu") + (a.cves.length ? pill(a.cves.length + " CVEs", "red") : "") + '</div></div><div class="row"><button class="btn pri" id="dl-kql">Hunt pack (KQL)</button><button class="btn" id="dl-ya">YARA-L</button><button class="btn" id="dl-md">Report (Markdown)</button></div></div>' +
      '<div class="grid g21"><div class="grid" style="align-content:start"><div id="ra-rl"></div><div class="card"><header><h2>Threat report</h2>' + ext(a.url, "MITRE page", "") + "</header><p>" + esc(a.report.replace(/^"/, "")) + '</p><p class="muted" style="margin:10px 0 0;font-size:13px">Profile from MITRE ATT&amp;CK, last updated by MITRE on ' + esc(a.modified || "an unknown date") + '. MITRE revises these a few times a year, so this section changes rarely. New activity shows under In the news.</p></div>' +
      '<div class="card"><header><h2>Techniques by tactic</h2><span class="muted">green means a starter hunt exists</span></header><div class="ttp">' + tacs.map(function (tac) { return "<div><h4>" + esc(IDX.names[tac] || tac) + "</h4>" + byTac[tac].map(function (t) { return '<a class="pill ' + (t.hunt ? "hv" : "") + '" href="#/hunts/' + t.id + '" data-tip="' + esc(t.name) + '">' + esc(t.id) + " " + esc(t.name) + "</a>"; }).join("") + "</div>"; }).join("") + "</div></div>" +
      (a.campaigns.length ? '<div class="card"><header><h2>Campaigns</h2></header><div class="tl">' + a.campaigns.map(function (c) { return "<div><b>" + ext(c.url, esc(c.name), "") + ' <span class="muted" style="font-weight:400">' + esc(c.first) + " to " + esc(c.last || "now") + "</span></b><span class=\"muted\">" + esc(c.desc) + "</span></div>"; }).join("") + "</div></div>" : "") +
      '<div class="card"><header><h2>In the news</h2></header>' + (news.length ? news.slice(0, 8).map(function (n) { return story(n); }).join("") : '<div class="empty">No stories name this actor in the last two weeks.</div>') + "</div></div>" +

      '<div class="grid" style="align-content:start"><div class="card"><header><h2>Targets</h2><span class="muted">per MITRE text</span></header>' + (a.industries.length ? C.bars(a.industries.map(function (x, i) { return { label: x[0], value: x[1], max: maxInd, color: PAL[i % 4], text: "", tip: x[0] + ": mentioned " + x[1] + " times" }; })) : '<div class="muted">The description does not name target industries.</div>') + "</div>" +
      '<div class="card"><header><h2>CVEs tied to this actor</h2></header>' + (a.cves.length ? a.cves.map(function (c) { var k = IDX.kev[c]; return '<a class="rule" href="#/vulns/' + esc(c) + '"><span class="mono" style="color:var(--y)">' + esc(c) + "</span><b>" + esc(k ? k.name : "Not on the CISA exploited list") + "</b><small>" + (k ? "exploited" : "") + "</small></a>"; }).join("") : '<div class="muted">MITRE does not cite CVEs for this actor.</div>') + "</div>" +
      '<div class="card"><header><h2>Tools and malware</h2></header><div class="tags">' + (a.software.map(function (s) { return ext("https://attack.mitre.org/software/" + s.id, esc(s.name), "pill " + (s.type === "malware" ? "red" : "blu")); }).join("") || '<span class="muted">None listed.</span>') + "</div></div>" +
      '<div class="card"><header><h2>Detection coverage</h2></header><div class="cover">' + C.ring(cov, "Technique coverage", "#3ddc97") + '<div class="muted" style="font-size:13.5px">' + covered + " of " + a.techniques.length + " techniques have a KQL or YARA-L starter. " + fmt(rules) + " community Sigma and Sentinel rules map to the same techniques.</div></div></div></div></div>";
    if (window.Ransom) Ransom.load().then(function (d) { var el = document.getElementById("ra-rl"); if (el && d) el.innerHTML = Ransom.forActor(a, d); });
    function pack(kind) { return packFor(a, kind); }
    $("#dl-kql").onclick = function () { download("kryptik_" + a.name.replace(/\W+/g, "_") + "_hunts.kql", pack("kql")); toast("KQL hunt pack downloaded"); };
    $("#dl-ya").onclick = function () { download("kryptik_" + a.name.replace(/\W+/g, "_") + "_hunts.yaral", pack("yaral")); toast("YARA-L pack downloaded"); };
    $("#dl-md").onclick = function () { download("kryptik_" + a.name.replace(/\W+/g, "_") + "_report.md", reportMd(a, byTac, tacs)); toast("Report downloaded"); };
  }
  function packFor(a, kind) {
    var seen = {}, out = ["// KRYPTIK hunt pack for " + a.name + ". Starter queries. Test them in your own environment first.", ""];
    a.techniques.forEach(function (tid) { var h = huntFor(tid); if (!h || seen[h.id]) return; seen[h.id] = 1; if (!h[kind]) return; out.push("// ---- " + h.id + " " + h.name + " (" + h.tactic + ") ----", h[kind], ""); });
    return out.join("\n");
  }
  function reportMd(a, byTac, tacs) {
    var L = ["# " + a.name + " threat report", "", "Aliases: " + (a.aliases.join(", ") || "none"), "Attributed: " + (a.origin || "not stated") + "   Motive: " + (a.motives.join(", ") || "not stated"), "Source: " + a.url + " (MITRE ATT&CK, " + D.summary.attack_version + ")", "", "## Summary", a.report, "", "## Targets (per MITRE text)", a.industries.map(function (x) { return "- " + x[0]; }).join("\n") || "- not stated", "", "## CVEs cited", a.cves.map(function (c) { var k = IDX.kev[c]; return "- " + c + (k ? " (CISA exploited, " + k.name + ")" : ""); }).join("\n") || "- none", "", "## Techniques"];
    tacs.forEach(function (t) { L.push("### " + (IDX.names[t] || t)); byTac[t].forEach(function (x) { L.push("- " + x.id + " " + x.name + (x.hunt ? " [starter hunt]" : "")); }); });
    L.push("", "## Tools", a.software.map(function (s) { return "- " + s.name + " (" + s.type + ")"; }).join("\n"), "", "Generated by KRYPTIK. Industries and origin are read from MITRE wording and are not ground truth.");
    return L.join("\n");
  }

  /* ---------- VULNS ---------- */
  function vulns(arg) {
    var all = D.kev, st = { q: "", t: "", v: "", r: false, f: "", sort: "prio", dir: -1, p: 0 }, PER = 40;
    var types = uniq(all.map(function (k) { return k.vtype; })), vendors = {}; all.forEach(function (k) { vendors[k.vendor] = (vendors[k.vendor] || 0) + 1; });
    var topV = Object.keys(vendors).sort(function (a, b) { return vendors[b] - vendors[a]; }).slice(0, 30).sort();
    var s = D.summary;
    view.innerHTML = '<div class="ph"><h1>Vulnerabilities</h1><p>Every vulnerability CISA confirms is being exploited, ranked by a priority score: exploit probability (FIRST EPSS), ransomware use and how recently it was added. Open one for a patch plan and the hunts that find exploitation.</p></div>' +
      '<div class="grid g3"><div class="card"><header><h2>Added per month</h2></header>' + C.columns(s.kev_by_month || [], { color: "#ff2e3f", unit: "added", width: 440, height: 330, fmtX: function (d) { return d.slice(2); } }) + '</div><div class="card"><header><h2>By type</h2></header>' + C.donut((s.kev_types || []).map(function (t) { return { label: t[0], value: t[1] }; }), { size: 150, center: { big: fmt(all.length), small: "total" } }) + '</div><div class="card"><header><h2>Most affected vendors</h2></header>' + C.bars((s.kev_vendors || []).slice(0, 7).map(function (v, i) { return { label: v[0], value: v[1], color: PAL[i % 4] }; })) + "</div></div>" +
      '<div class="filters mt"><input type="search" id="v-q" placeholder="CVE, vendor or product"><select id="v-t"><option value="">Any type</option>' + types.map(function (t) { return "<option>" + esc(t) + "</option>"; }).join("") + '</select><select id="v-v"><option value="">Any vendor</option>' + topV.map(function (t) { return "<option>" + esc(t) + "</option>"; }).join("") + '</select><select id="v-f"><option value="">Any age</option><option value="7">Added in 7 days</option><option value="30">Added in 30 days</option><option value="90">Added in 90 days</option></select><label><input type="checkbox" id="v-r"> Used by ransomware (CISA)</label><span class="muted" id="v-c"></span></div>' +
      '<div class="tbl-wrap"><table><thead><tr><th class="s" data-k="prio">Priority</th><th class="s" data-k="id">CVE</th><th>Product</th><th>Type</th><th class="s" data-k="epss">Exploit chance</th><th class="s" data-k="added">Added</th><th class="s" data-k="due">Due</th></tr></thead><tbody id="v-b"></tbody></table></div><div class="pager"><button class="btn" id="v-prev">Previous</button><span id="v-pg"></span><button class="btn" id="v-next">Next</button></div>';
    function filtered() {
      var q = st.q.toLowerCase();
      var l = all.filter(function (k) { return (!q || (k.id + " " + k.vendor + " " + k.product + " " + k.name).toLowerCase().indexOf(q) >= 0) && (!st.t || k.vtype === st.t) && (!st.v || k.vendor === st.v) && (!st.r || k.ransom) && (!st.f || (k.days != null && k.days <= +st.f)); });
      var key = st.sort; l.sort(function (a, b) { var x = a[key], y = b[key]; if (x == null) x = -1; if (y == null) y = -1; return (x < y ? -1 : x > y ? 1 : 0) * st.dir; });
      return l;
    }
    function draw() {
      var l = filtered(), pages = Math.max(1, Math.ceil(l.length / PER)); st.p = Math.min(st.p, pages - 1);
      $("#v-c").textContent = fmt(l.length) + " vulnerabilities";
      $("#v-b").innerHTML = l.slice(st.p * PER, st.p * PER + PER).map(function (k) { return '<tr data-vuln="' + esc(k.id) + '" data-go><td><span class="prio" style="background:' + prioCol(k.prio) + '">' + k.prio + '</span></td><td class="mono">' + esc(k.id) + "</td><td><b>" + esc(k.vendor) + "</b> " + esc(k.product) + (k.ransom ? ' <span class="pill red">ransomware</span>' : "") + (k.days != null && k.days <= 7 ? ' <span class="pill grn">new</span>' : "") + '</td><td class="muted">' + esc(k.vtype) + "</td><td>" + pct(k.epss) + "</td><td>" + esc(k.added) + "</td><td>" + esc(k.due || "") + "</td></tr>"; }).join("") || '<tr><td colspan="7" class="empty">Nothing matches. Loosen the filters.</td></tr>';
      $("#v-pg").textContent = "Page " + (st.p + 1) + " of " + pages; $("#v-prev").disabled = st.p === 0; $("#v-next").disabled = st.p >= pages - 1;
    }
    draw();
    function bind(id, k, chk) { $(id).oninput = $(id).onchange = function () { st[k] = chk ? this.checked : this.value; st.p = 0; draw(); }; }
    bind("#v-q", "q"); bind("#v-t", "t"); bind("#v-v", "v"); bind("#v-f", "f"); bind("#v-r", "r", true);
    $("#v-prev").onclick = function () { st.p--; draw(); }; $("#v-next").onclick = function () { st.p++; draw(); };
    $$("th.s").forEach(function (th) { th.onclick = function () { var k = th.dataset.k; if (st.sort === k) st.dir *= -1; else { st.sort = k; st.dir = k === "id" ? 1 : -1; } draw(); }; });
    if (arg) vulnDrawer(arg);
  }

  /* ---------- exploit timeline: what happened to one flaw, in order, built only from data KRYPTIK already holds ---------- */
  var PTP = null;
  function patchData() { return PTP || (PTP = fetch("data/patchtuesday.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).catch(function () { return null; })); }
  function dayNum(iso) { return Math.floor(Date.parse(String(iso).slice(0, 10) + "T00:00:00Z") / 864e5); }
  function timelineHtml(k, news, pt) {
    var ev = [], today = Math.floor(Date.now() / 864e5);
    if (pt && pt.date) { var hit = (pt.exploited || []).concat(pt.disclosed || []).filter(function (x) { return x.id === k.id; })[0]; if (hit) ev.push({ d: pt.date, t: "Microsoft published a fix", note: "Patch Tuesday, " + (pt.title || pt.release || ""), c: "grn" }); }
    var firstStory = (news || []).map(function (n) { return String(n.d).slice(0, 10); }).sort()[0];
    ev.push({ d: String(k.added).slice(0, 10), t: "CISA added it to the exploited list", note: "Proof that attackers were already using it", c: "red" });
    if (firstStory) ev.push({ d: firstStory, t: "First story KRYPTIK collected that names it", note: "Only the last two weeks of news are kept", c: "blu" });
    if (k.due) ev.push({ d: String(k.due).slice(0, 10), t: dayNum(k.due) < today ? "CISA's fix deadline passed" : "CISA's fix deadline", note: "The date US agencies had to patch by", c: "yel" });
    ev = ev.filter(function (e) { return !isNaN(dayNum(e.d)); }).sort(function (a, b) { return a.d < b.d ? -1 : a.d > b.d ? 1 : 0; });
    if (!ev.length) return "";
    var d0 = dayNum(ev[0].d), span = Math.max(1, dayNum(ev[ev.length - 1].d) - d0), t0 = Math.max(today, dayNum(ev[ev.length - 1].d)), full = Math.max(1, t0 - d0);
    var patchEv = ev.filter(function (e) { return e.c === "grn"; })[0], kevEv = ev.filter(function (e) { return e.c === "red"; })[0];
    var facts = [];
    facts.push(["Since CISA listed it", (today - dayNum(kevEv.d)) + " days"]);
    if (patchEv) { var g = dayNum(kevEv.d) - dayNum(patchEv.d); facts.push(["Fix to CISA listing", g < 0 ? "listed " + (-g) + " days before the fix" : g + (g === 1 ? " day" : " days")]); }
    var track = '<div class="xt-track" role="img" aria-label="The dates above on one line"><i class="xt-now" style="left:' + ((today - d0) / full * 100).toFixed(2) + '%" title="Today"></i>' + ev.map(function (e) { return '<b class="xt-dot ' + e.c + '" style="left:' + ((dayNum(e.d) - d0) / full * 100).toFixed(2) + '%" title="' + esc(e.d + " " + e.t) + '"></b>'; }).join("") + '</div><div class="xt-ends"><span>' + esc(ev[0].d) + "</span><span>today</span></div>";
    var list = ev.map(function (e) { var off = dayNum(e.d) - d0; return '<div class="xt-row"><span class="xt-day">' + (off === 0 ? "day 0" : "day " + off) + '</span><i class="xt-dot ' + e.c + '"></i><div><b>' + esc(e.t) + '</b> <span class="muted">' + esc(e.d) + '</span><div class="muted" style="font-size:12.5px">' + esc(e.note) + "</div></div></div>"; }).join("");
    return '<div class="xt">' + track + '<div class="xt-facts">' + facts.map(function (f) { return "<div><b>" + esc(f[1]) + "</b><span>" + esc(f[0]) + "</span></div>"; }).join("") + "</div>" + list + '<p class="muted" style="font-size:12.5px;margin:10px 0 0">Built from dates KRYPTIK holds: CISA, Microsoft Patch Tuesday and the news it collects. It does not show when attacks first started, because no free public source states that.</p></div>';
  }

  var VIP = null;
  function vulnInfo() { return VIP || (VIP = fetch("data/vulninfo.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (d) { return d && d.items ? d.items : null; }).catch(function () { return null; })); }
  function vulnInfoHtml(it) {
    if (!it) return "";
    var out = "";
    if (it.cvss) out += '<div class="facts"><div class="fact"><span>Severity score (CVSS ' + esc(it.cvss.v) + ')</span><span><b>' + esc(it.cvss.s) + "</b> " + esc(it.cvss.sev) + (it.cvss.vec ? ' <span class="muted mono" style="font-size:12px">' + esc(it.cvss.vec) + "</span>" : "") + "</span></div>" +
      (it.cwe && it.cwe.length ? '<div class="fact"><span>Weakness types</span><span>' + it.cwe.map(function (c) { return '<a target="_blank" rel="noopener noreferrer" href="https://cwe.mitre.org/data/definitions/' + encodeURIComponent(c.replace("CWE-", "")) + '.html">' + esc(c) + "</a>"; }).join(", ") + "</span></div>" : "") + "</div>";
    if (it.pk && it.pk.length) out += '<h4 style="margin:12px 0 6px">Affected software packages</h4><div class="tbl-wrap"><table><thead><tr><th>Ecosystem</th><th>Package</th><th>Vulnerable versions</th><th>Fixed in</th></tr></thead><tbody>' + it.pk.map(function (p) { return "<tr><td>" + esc(p.e) + '</td><td class="mono">' + esc(p.n) + "</td><td>" + esc(p.r || "not stated") + "</td><td>" + esc(p.f || "no fix listed") + "</td></tr>"; }).join("") + "</tbody></table></div>" + (it.gh ? '<p style="margin:8px 0 0"><a class="btn" target="_blank" rel="noopener noreferrer" href="https://github.com/advisories/' + encodeURIComponent(it.gh) + '">GitHub advisory ' + esc(it.gh) + "</a></p>" : "");
    if (!out) return "";
    return out + '<p class="muted" style="font-size:12.5px;margin:10px 0 0">Scores: <a target="_blank" rel="noopener noreferrer" href="https://nvd.nist.gov/">NVD</a>. Packages: <a target="_blank" rel="noopener noreferrer" href="https://github.com/advisories">GitHub Advisory Database</a> (CC BY 4.0). Not every flaw has both.</p>';
  }
  function vulnDrawer(id) {
    var k = IDX.kev[id];
    if (!k) { openDrawer("<h2>" + esc(id) + '</h2><p class="muted">This CVE is not on the CISA exploited list, so KRYPTIK has no report for it. Check the <a style="color:var(--y)" target="_blank" rel="noopener" href="https://nvd.nist.gov/vuln/detail/' + esc(id) + '">NVD entry</a>.</p>', "#/vulns/" + id); return; }
    var h = k.hunt ? D.hunts.techniques[k.hunt] : null, rules = k.tech ? rulesFor(k.tech) : null, news = IDX.cveNews[id] || [], acts = IDX.cveActors[id] || [];
    openDrawer('<div class="tags"><span class="prio" style="background:' + prioCol(k.prio) + '" data-tip="Priority score">' + k.prio + "</span>" + (k.ransom ? pill("Used in ransomware", "red") : "") + (k.days != null && k.days <= 7 ? pill("Added this week", "grn") : "") + pill(k.vtype, "blu") + "</div><h2>" + esc(k.id) + '</h2><p><b>' + esc(k.name) + '</b></p><p class="muted">' + esc(k.desc) + "</p>" +
      '<section><h4>Facts</h4><div class="facts"><div class="fact"><span>Affected</span><span>' + esc(k.vendor) + " " + esc(k.product) + '</span></div><div class="fact"><span>Added to CISA list</span><span>' + esc(k.added) + '</span></div><div class="fact"><span>CISA due date</span><span>' + esc(k.due || "none") + '</span></div><div class="fact"><span>Exploit chance (EPSS)</span><span>' + pct(k.epss) + " in the next 30 days, higher than " + (k.pct == null ? "n/a" : Math.round(k.pct * 100) + "%") + ' of all CVEs</span></div><div class="fact"><span>Weakness</span><span>' + esc((k.cwes || []).join(", ") || "not listed") + "</span></div></div></section>" +
      '<section id="vx-sc" hidden><h4>Score and affected software</h4><div id="vx-sc-b"></div></section>' +
      '<section><h4>Exploit timeline</h4><div id="vx-tl">' + timelineHtml(k, news, null) + '</div></section>' +
      '<section><h4>How to fix it</h4><ol class="steps">' + k.steps.map(function (s) { return "<li><span>" + esc(s) + "</span></li>"; }).join("") + '</ol><div class="row mt">' + ext("https://nvd.nist.gov/vuln/detail/" + k.id, "NVD entry", "btn") + (k.notes ? ext(k.notes, "Vendor advisory", "btn") : "") + ext("https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + k.id, "CISA catalog", "btn") + "</div></section>" +
      (h ? '<section><h4>Hunt for exploitation</h4><p class="muted">' + esc(h.note) + "</p>" + code(h.kql, "KQL") + '<a class="btn" href="#/hunts/' + esc(h.id) + '">All languages and community rules</a></section>' : (k.tech ? '<section><h4>Hunt for exploitation</h4><a class="btn" href="#/hunts/' + esc(k.tech) + '">Open ' + esc(k.tech) + " hunts</a></section>" : "")) +
      (rules && (rules.sigma_n + rules.sentinel_n) ? '<section><h4>Community detections for ' + esc(k.tech) + "</h4><p class=\"muted\">" + rules.sigma_n + " Sigma and " + rules.sentinel_n + " Sentinel rules. The first few:</p>" + rules.sigma.slice(0, 3).concat(rules.sentinel.slice(0, 2)).map(ruleRow).join("") + "</section>" : "") +
      (acts.length ? "<section><h4>Threat actors tied to it</h4><div class=\"tags\">" + acts.slice(0, 12).map(function (a) { return pill(a.name, "blu", "#/actors/" + a.id); }).join("") + "</div></section>" : "") +
      (news.length ? "<section><h4>In the news</h4>" + news.slice(0, 5).map(function (n) { return story(n); }).join("") + "</section>" : ""), "#/vulns/" + id);
    vulnInfo().then(function (m) { var h = vulnInfoHtml(m && m[id]), sec = document.getElementById("vx-sc"); if (h && sec) { document.getElementById("vx-sc-b").innerHTML = h; sec.hidden = false; } });
    patchData().then(function (pt) { var el = document.getElementById("vx-tl"); if (el && pt) el.innerHTML = timelineHtml(k, news, pt); });
  }
  function ruleRow(r) { return '<a class="rule" target="_blank" rel="noopener noreferrer" href="' + esc(safeUrl(r.u)) + '"><span class="sev ' + esc(r.l) + '">' + esc(r.l) + "</span><b>" + esc(r.t) + "</b><small>" + esc(r.p) + "</small></a>"; }

  /* ---------- IOCS ---------- */
  function iocs() {
    var all = D.iocs, st = { q: "", t: "", b: "", s: "", st: "", min: 0, defang: true, sort: "s", dir: -1, p: 0, nw: false, rp: false }, PER = 50;
    var feeds = {}; D.summary.feeds.forEach(function (f) { feeds[f.id] = f; });
    view.innerHTML = '<div class="ph"><h1>Indicators <span class="livebadge" id="i-live"><i></i></span></h1><p>Scored by how many independent sources agree and how fresh the sighting is. An indicator that drops out of every feed decays and then expires. A listing is something to investigate, not proof of compromise.</p></div>' +
      '<div class="grid g3"><div class="card"><header><h2>By severity</h2></header>' + C.donut(["critical", "high", "medium"].map(function (b, i) { return { label: b, value: D.summary.by_band[b] || 0, color: ["#ff2e3f", "#ff7ab6", "#ff2e3f"][i] }; }), { size: 150, center: { big: fmt(all.length), small: "indicators" } }) + '</div><div class="card"><header><h2>By source</h2></header>' + C.bars(Object.keys(D.summary.by_source).map(function (s, i) { return { label: (feeds[s] || {}).name || s, value: D.summary.by_source[s], color: PAL[i % 5] }; })) + '</div><div class="card"><header><h2>Take them with you</h2></header><p class="muted" style="margin-bottom:12px">Load these straight into your tools. They refresh with every run.</p><div class="row"><a class="btn" href="exports/sentinel_watchlist_ips.csv">Sentinel watchlist (IPs)</a><a class="btn" href="exports/sentinel_watchlist_urls.csv">Sentinel watchlist (URLs)</a><a class="btn" href="exports/secops_reference_ips.txt">SecOps list (IPs)</a><a class="btn" href="exports/secops_reference_urls.txt">SecOps list (URLs)</a></div></div></div>' +
      '<div class="filters mt"><input type="search" id="i-q" placeholder="Search an IP, domain, URL, hash or report name"><select id="i-t"><option value="">All types</option><option value="ip">IP address</option><option value="cidr">Network range</option><option value="url">URL</option><option value="domain">Domain</option><option value="sha256">File hash</option></select><select id="i-b"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option></select><select id="i-s"><option value="">All sources</option>' + Object.keys(D.summary.by_source).map(function (s) { return '<option value="' + s + '">' + esc((feeds[s] || {}).name || s) + "</option>"; }).join("") + '</select><label>Min score <input type="range" id="i-m" min="0" max="100" value="0"><span id="i-mv">0</span></label><label><input type="checkbox" id="i-n"> New in the last 24 hours</label><label><input type="checkbox" id="i-r"> Linked to a report</label><label><input type="checkbox" id="i-d" checked> Defang URLs</label><button class="btn" id="i-csv">Export filtered CSV</button><span class="muted" id="i-c"></span></div>' +
      '<div class="tbl-wrap"><table><thead><tr><th class="s" data-k="v">Indicator</th><th>Type</th><th class="s" data-k="s">Score</th><th>Severity</th><th>Sources</th><th class="s" data-k="l">Last seen</th></tr></thead><tbody id="i-b2"></tbody></table></div><div class="pager"><button class="btn" id="i-prev">Previous</button><span id="i-pg"></span><button class="btn" id="i-next">Next</button></div>';
    var since24 = new Date(Date.now() - 864e5).toISOString().slice(0, 10);
    $("#i-live").title = "Updated " + ago(D.summary.generated) + ". Rebuilt every hour."; $("#i-live").appendChild(document.createTextNode(" updated " + ago(D.summary.generated)));
    function dfg(v, t) { return st.defang && t === "url" ? v.replace(/^http/i, "hxxp").replace(/\./g, "[.]") : v; }
    function filtered() {
      var q = st.q.toLowerCase();
      var l = all.filter(function (i) { return (!q || i.v.toLowerCase().indexOf(q) >= 0 || (((i.m || {}).report || "").toLowerCase().indexOf(q) >= 0)) && (!st.nw || i.f >= since24) && (!st.rp || (i.m || {}).report) && (!st.t || i.t === st.t) && (!st.b || i.b === st.b) && (!st.s || i.src.indexOf(st.s) >= 0) && i.s >= st.min; });
      var k = st.sort; l.sort(function (a, b) { return (a[k] < b[k] ? -1 : a[k] > b[k] ? 1 : 0) * st.dir; }); return l;
    }
    function draw() {
      var l = filtered(), pages = Math.max(1, Math.ceil(l.length / PER)); st.p = Math.min(st.p, pages - 1);
      $("#i-c").textContent = fmt(l.length) + " indicators";
      $("#i-b2").innerHTML = l.slice(st.p * PER, st.p * PER + PER).map(function (i) { return '<tr data-ioc="' + esc(i.t + "|" + i.v) + '" data-go><td class="mono" style="word-break:break-all">' + esc(dfg(i.v, i.t)) + "</td><td>" + esc(i.t) + '</td><td><span class="prio" style="background:' + prioCol(i.s) + '">' + i.s + '</span></td><td><span class="sev ' + esc(i.b) + '">' + esc(i.b) + '</span></td><td class="muted">' + i.src.map(function (s) { return esc((feeds[s] || {}).name || s); }).join(", ") + "</td><td>" + esc(i.l) + "</td></tr>"; }).join("");
      $("#i-pg").textContent = "Page " + (st.p + 1) + " of " + pages; $("#i-prev").disabled = st.p === 0; $("#i-next").disabled = st.p >= pages - 1;
    }
    draw();
    function bind(id, k) { $(id).oninput = $(id).onchange = function () { st[k] = this.value; st.p = 0; draw(); }; }
    bind("#i-q", "q"); bind("#i-t", "t"); bind("#i-b", "b"); bind("#i-s", "s");
    $("#i-m").oninput = function () { st.min = +this.value; $("#i-mv").textContent = this.value; st.p = 0; draw(); };
    $("#i-d").onchange = function () { st.defang = this.checked; draw(); };
    $("#i-n").onchange = function () { st.nw = this.checked; st.p = 0; draw(); };
    $("#i-r").onchange = function () { st.rp = this.checked; st.p = 0; draw(); };
    $("#i-prev").onclick = function () { st.p--; draw(); }; $("#i-next").onclick = function () { st.p++; draw(); };
    $$("th.s").forEach(function (th) { th.onclick = function () { var k = th.dataset.k; if (st.sort === k) st.dir *= -1; else { st.sort = k; st.dir = -1; } draw(); }; });
    $("#i-csv").onclick = function () { var l = filtered(); download("kryptik_indicators.csv", "indicator,type,score,severity,sources,last_seen\n" + l.map(function (i) { return [i.v, i.t, i.s, i.b, i.src.join("|"), i.l].map(function (x) { var s = String(x); return /^[=+\-@]/.test(s) ? "'" + s : s; }).join(","); }).join("\n"), "text/csv"); toast(fmt(l.length) + " rows exported"); };
  }
  /* Query templates for one indicator, in the languages SOC teams use. Field names differ per environment, so these are starting points. */
  function q1(v) { return String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"'); }
  function iocQueries(i) {
    var v = q1(i.v), t = i.t, host = "";
    if (t === "url") { try { host = new URL(i.v).hostname; } catch (e) { host = ""; } }
    var Q = [];
    if (t === "ip") Q = [
      ["KQL (Sentinel, Defender)", 'let ioc = "' + v + '";\nunion isfuzzy=true\n  (CommonSecurityLog | where DestinationIP == ioc or SourceIP == ioc | project TimeGenerated, Source="Firewall", SourceIP, DestinationIP, DeviceVendor),\n  (DeviceNetworkEvents | where RemoteIP == ioc or LocalIP == ioc | project TimeGenerated, Source="Defender", DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName),\n  (SigninLogs | where IPAddress == ioc | project TimeGenerated, Source="Entra sign in", UserPrincipalName, IPAddress, ResultType)\n| sort by TimeGenerated desc'],
      ["Splunk SPL", 'index=* (src_ip="' + v + '" OR dest_ip="' + v + '" OR src="' + v + '" OR dest="' + v + '")\n| stats count earliest(_time) as first latest(_time) as last by index, sourcetype, src_ip, dest_ip\n| convert ctime(first) ctime(last)'],
      ["Elastic (KQL)", 'source.ip: "' + v + '" or destination.ip: "' + v + '" or related.ip: "' + v + '"'],
      ["CrowdStrike LogScale", '#event_simpleName=NetworkConnectIP4 RemoteAddressIP4="' + v + '"\n| groupBy([ComputerName, RemoteAddressIP4, RemotePort])'],
      ["QRadar AQL", "SELECT DATEFORMAT(starttime,'YYYY-MM-dd HH:mm:ss') AS time, sourceip, destinationip, LOGSOURCENAME(logsourceid) AS logsource FROM events WHERE sourceip='" + v + "' OR destinationip='" + v + "' LAST 7 DAYS"]];
    else if (t === "cidr") Q = [
      ["KQL (Sentinel, Defender)", 'let range = "' + v + '";\nunion isfuzzy=true\n  (DeviceNetworkEvents | where ipv4_is_in_range(RemoteIP, range) | project TimeGenerated, DeviceName, RemoteIP, RemotePort),\n  (CommonSecurityLog | where ipv4_is_in_range(DestinationIP, range) | project TimeGenerated, SourceIP, DestinationIP)\n| sort by TimeGenerated desc'],
      ["Splunk SPL", 'index=* | where cidrmatch("' + v + '", dest_ip) OR cidrmatch("' + v + '", src_ip)\n| stats count by index, sourcetype, src_ip, dest_ip'],
      ["Elastic (KQL)", 'destination.ip: "' + v + '" or source.ip: "' + v + '"'],
      ["CrowdStrike LogScale", '#event_simpleName=NetworkConnectIP4\n| cidr(RemoteAddressIP4, subnet="' + v + '")\n| groupBy([ComputerName, RemoteAddressIP4])'],
      ["QRadar AQL", "SELECT sourceip, destinationip, LOGSOURCENAME(logsourceid) FROM events WHERE INCIDR('" + v + "', destinationip) LAST 7 DAYS"]];
    else if (t === "domain") Q = [
      ["KQL (Sentinel, Defender)", 'let ioc = "' + v + '";\nunion isfuzzy=true\n  (DnsEvents | where Name == ioc or Name endswith strcat(".", ioc) | project TimeGenerated, Source="DNS", Computer, ClientIP, Name),\n  (DeviceNetworkEvents | where RemoteUrl has ioc | project TimeGenerated, Source="Defender", DeviceName, RemoteUrl, InitiatingProcessFileName),\n  (UrlClickEvents | where Url has ioc | project TimeGenerated, Source="Email click", AccountUpn, Url)\n| sort by TimeGenerated desc'],
      ["Splunk SPL", 'index=* (query="' + v + '" OR query="*.' + v + '" OR url="*' + v + '*" OR dest_host="' + v + '")\n| stats count by index, sourcetype, src_ip, query, url'],
      ["Elastic (KQL)", 'dns.question.name: "' + v + '" or url.domain: "' + v + '" or destination.domain: "' + v + '"'],
      ["CrowdStrike LogScale", '#event_simpleName=DnsRequest DomainName="' + v + '"\n| groupBy([ComputerName, DomainName])'],
      ["QRadar AQL", "SELECT DATEFORMAT(starttime,'YYYY-MM-dd HH:mm:ss') AS time, sourceip, URL FROM events WHERE URL ILIKE '%" + v + "%' LAST 7 DAYS"]];
    else if (t === "url") Q = [
      ["KQL (Sentinel, Defender)", 'let ioc = "' + v + '";\nunion isfuzzy=true\n  (DeviceNetworkEvents | where RemoteUrl == ioc or RemoteUrl has "' + q1(host) + '" | project TimeGenerated, DeviceName, RemoteUrl, InitiatingProcessFileName),\n  (UrlClickEvents | where Url == ioc | project TimeGenerated, AccountUpn, Url, ActionType),\n  (EmailUrlInfo | where Url == ioc | project TimeGenerated, NetworkMessageId, Url)\n| sort by TimeGenerated desc'],
      ["Splunk SPL", 'index=* (url="' + v + '" OR uri="' + v + '")\n| stats count by index, sourcetype, src_ip, url'],
      ["Elastic (KQL)", 'url.full: "' + v + '"'],
      ["CrowdStrike LogScale", '#event_simpleName=DnsRequest DomainName="' + q1(host) + '"\n| groupBy([ComputerName, DomainName])'],
      ["QRadar AQL", "SELECT DATEFORMAT(starttime,'YYYY-MM-dd HH:mm:ss') AS time, sourceip, URL FROM events WHERE URL='" + v + "' LAST 7 DAYS"]];
    else if (t === "sha256") Q = [
      ["KQL (Sentinel, Defender)", 'let ioc = "' + v + '";\nunion isfuzzy=true\n  (DeviceFileEvents | where SHA256 == ioc | project TimeGenerated, DeviceName, FileName, FolderPath, ActionType),\n  (DeviceProcessEvents | where SHA256 == ioc | project TimeGenerated, DeviceName, FileName, ProcessCommandLine),\n  (EmailAttachmentInfo | where SHA256 == ioc | project TimeGenerated, SenderFromAddress, FileName)\n| sort by TimeGenerated desc'],
      ["Splunk SPL", 'index=* (file_hash="' + v + '" OR SHA256="' + v + '" OR sha256="' + v + '")\n| stats count by index, sourcetype, host, file_name'],
      ["Elastic (KQL)", 'file.hash.sha256: "' + v + '" or process.hash.sha256: "' + v + '"'],
      ["CrowdStrike LogScale", 'SHA256HashData="' + v + '"\n| groupBy([ComputerName, FileName, SHA256HashData])'],
      ["QRadar AQL", "SELECT DATEFORMAT(starttime,'YYYY-MM-dd HH:mm:ss') AS time, sourceip, \"SHA256 Hash\" FROM events WHERE \"SHA256 Hash\"='" + v + "' LAST 7 DAYS"]];
    var yl = { ip: '$e.target.ip = "' + v + '" or $e.principal.ip = "' + v + '"', cidr: 'net.ip_in_range_cidr($e.target.ip, "' + v + '") or net.ip_in_range_cidr($e.principal.ip, "' + v + '")', domain: '$e.network.dns.questions.name = "' + v + '" or $e.target.hostname = "' + v + '"', url: '$e.target.url = "' + v + '"', sha256: '$e.target.file.sha256 = "' + v + '" or $e.principal.process.file.sha256 = "' + v + '"' }[t];
    if (yl) Q.splice(1, 0, ["YARA-L (Google SecOps)", 'rule kryptik_ioc_match {\n  meta:\n    author = "kryptik"\n    severity = "MEDIUM"\n  events:\n    ' + yl + '\n  condition:\n    $e\n}']);
    return Q;
  }
  function tokens(t) { var o = {}; String(t || "").toLowerCase().replace(/[^a-z0-9 ]+/g, " ").split(/\s+/).forEach(function (w) { if (w.length >= 4 && ["with", "that", "this", "from", "targeting", "campaign", "delivers", "lives", "microsoft", "store", "attack", "malware", "phishing"].indexOf(w) < 0) o[w] = 1; }); return Object.keys(o); }
  function iocDrawer(key) {
    var p = key.split("|"), i = D.iocs.filter(function (x) { return x.t === p[0] && x.v === p.slice(1).join("|"); })[0]; if (!i) return;
    var m = i.m || {}, feedName = {}; D.summary.feeds.forEach(function (f) { feedName[f.id] = f.name; });
    var host = ""; if (i.t === "url") { try { host = new URL(i.v).hostname; } catch (e) { } } else if (i.t === "domain") host = i.v;
    // Stories that name this indicator or its report
    var val = i.v.toLowerCase(), repT = tokens(m.report), said = [], rel = [];
    (D.news.items || []).forEach(function (n) {
      var tx = (n.t + " " + (n.x || "")).toLowerCase();
      if (val.length > 5 && tx.indexOf(val) >= 0 || (host && host.length > 5 && tx.indexOf(host) >= 0)) said.push(n);
      else if (repT.length >= 2) { var hit = repT.filter(function (w) { return tx.indexOf(w) >= 0; }).length; if (hit >= 2 && hit >= repT.length * .6) rel.push(n); }
    });
    // Groups known to use the malware family, from ATT&CK software lists
    var fam = String(m.malware || "").toLowerCase(), grp = fam.length > 2 ? D.actors.filter(function (a) { return (a.software || []).some(function (s) { return String(s.name).toLowerCase() === fam; }); }) : [];
    var rows = '<div class="facts"><div class="fact"><span>Score</span><span>' + i.s + ' out of 100</span></div><div class="fact"><span>Listed by</span><span>' + esc(i.src.map(function (s) { return feedName[s] || s; }).join(", ")) + '</span></div><div class="fact"><span>First seen</span><span>' + esc(i.f) + '</span></div><div class="fact"><span>Last seen</span><span>' + esc(i.l) + "</span></div>" +
      (m.malware ? '<div class="fact"><span>Malware family</span><span>' + esc(m.malware) + "</span></div>" : "") + (m.report ? '<div class="fact"><span>From the report</span><span>' + esc(m.report) + "</span></div>" : "") + (m.lists ? '<div class="fact"><span>Blocklists</span><span>' + esc(m.lists) + " public lists</span></div>" : "") + "</div>";
    var ctx = "";
    if (grp.length) ctx += '<section><h4>Groups known to use ' + esc(m.malware) + '</h4><div class="tags">' + grp.slice(0, 12).map(function (a) { return pill(a.name, "blu", "#/actors/" + a.id); }).join("") + '</div><p class="muted">From the MITRE ATT&amp;CK software list. It shows who has used the family, not who owns this address.</p></section>';
    if (said.length) ctx += "<section><h4>Named in recent stories</h4>" + said.slice(0, 5).map(function (n) { return '<div class="rule"><b>' + ext(n.u, esc(n.t), "") + "</b><small>" + esc((IDX.src[n.s] || {}).name || n.s) + " · " + ago(n.d) + "</small></div>"; }).join("") + "</section>";
    if (rel.length) ctx += "<section><h4>Stories about the same report</h4>" + rel.slice(0, 4).map(function (n) { return '<div class="rule"><b>' + ext(n.u, esc(n.t), "") + "</b><small>" + esc((IDX.src[n.s] || {}).name || n.s) + " · " + ago(n.d) + "</small></div>"; }).join("") + "</section>";
    if (m.report && !said.length && !rel.length) ctx += '<section><h4>From the report</h4><p class="muted">' + esc(m.report) + '</p><div class="row">' + ext("https://www.google.com/search?q=" + encodeURIComponent(m.report + " IOC"), "Search for this report", "btn") + "</div></section>";
    if (!ctx) ctx = '<section><p class="muted">KRYPTIK found no named group, report or story for this indicator. Blocklist feeds list addresses without saying who is behind them, so this is a lead to investigate, not an attribution.</p></section>';
    var links = '<div class="row" style="margin:10px 0">' + (i.t === "ip" ? '<a class="btn" href="#/lookup/' + encodeURIComponent(i.v) + '">Full lookup</a>' : "") + (host ? '<a class="btn" href="#/lookup/' + encodeURIComponent(host) + '">Look up ' + esc(host) + "</a>" : "") + (i.t === "sha256" ? ext("https://www.virustotal.com/gui/file/" + i.v, "VirusTotal", "btn") + ext("https://bazaar.abuse.ch/browse.php?search=sha256%3A" + i.v, "MalwareBazaar", "btn") : "") + "</div>";
    // Only places that open with the indicator already filled in (each one tested). Others were removed.
    var REP = {
      url: [["Google Safe Browsing", "https://safebrowsing.google.com/safebrowsing/report_phish/?url=" + encodeURIComponent(i.v)]],
      domain: [["Google Safe Browsing", "https://safebrowsing.google.com/safebrowsing/report_phish/?url=" + encodeURIComponent("http://" + (host || i.v) + "/")], ["Registrar abuse contact", "#/osint/rdap/" + encodeURIComponent(host || i.v)]],
      ip: [["AbuseIPDB (free account)", "https://www.abuseipdb.com/report?ip=" + encodeURIComponent(i.v)], ["The network's abuse contact", "#/osint/asn/" + encodeURIComponent(i.v)]],
      cidr: [["The network's abuse contact", "#/osint/asn/" + encodeURIComponent(i.v.split("/")[0])]]
    }[i.t] || [];
    var report = REP.length ? '<section><h4>Report it</h4><p class="muted">KRYPTIK has no inbox of its own, because it has no server. These free forms open with the indicator already filled in.</p><div class="row">' + REP.map(function (r) { return /^#/.test(r[1]) ? '<a class="btn" href="' + esc(r[1]) + '">' + esc(r[0]) + "</a>" : ext(r[1], esc(r[0]), "btn"); }).join("") + "</div></section>" : "";
    var Q = iocQueries(i);
    var tabs = Q.length ? '<section><h4>Find it in your logs</h4><div class="tabs" data-tabs>' + Q.map(function (x, k) { return '<button class="' + (k ? "" : "on") + '" data-t="q' + k + '">' + esc(x[0]) + "</button>"; }).join("") + "</div>" + Q.map(function (x, k) { return '<div data-pane="q' + k + '"' + (k ? " hidden" : "") + ">" + code(x[1], x[0]) + "</div>"; }).join("") + '<p class="muted">Starting points for a single indicator. Table and field names differ per environment. For many indicators at once, use the exported watchlists on the Indicators page.</p></section>' : "";
    openDrawer('<div class="tags"><span class="sev ' + esc(i.b) + '">' + esc(i.b) + "</span>" + pill(i.t === "sha256" ? "file hash" : i.t) + pill(i.st, i.st === "active" ? "grn" : "yel") + (i.f >= new Date(Date.now() - 864e5).toISOString().slice(0, 10) ? pill("new today", "red") : "") + "</div><h2 class=\"mono\" style=\"word-break:break-all;font-size:22px\">" + esc(i.t === "url" ? i.v.replace(/^http/i, "hxxp").replace(/\./g, "[.]") : i.v) + "</h2>" + rows + links + ctx + report + tabs, null);
  }


  /* ---------- MATRIX ---------- */
  function matrix() {
    var order = D.summary.tactic_order, by = {}; D.techniques.forEach(function (t) { if (!t.sub) t.tactics.forEach(function (tac) { (by[tac] = by[tac] || []).push(t); }); });
    var max = Math.max.apply(null, D.techniques.map(function (t) { return t.actors; }).concat([1]));
    view.innerHTML = '<div class="ph"><h1>ATT&amp;CK matrix</h1><p>Every enterprise technique, shaded by how many tracked actors use it. Pick an actor to outline their footprint. A green dot means a starter hunt exists.</p></div><div class="filters"><select id="mx-a"><option value="">All actors</option>' + D.actors.map(function (a) { return '<option value="' + a.id + '">' + esc(a.name) + "</option>"; }).join("") + '</select><span class="legend-s">Fewer actors <i style="background:linear-gradient(90deg,rgba(255,46,63,.08),rgba(255,46,63,.75))"></i> more</span></div><div class="mx-scroll"><div class="mx" id="mx" style="grid-template-columns:repeat(' + order.length + ',158px)"></div></div>';
    function draw() {
      var aid = $("#mx-a").value, set = {}; if (aid) IDX.actor[aid].techniques.forEach(function (t) { set[t] = 1; });
      $("#mx").innerHTML = order.map(function (tac) {
        var l = (by[tac] || []).slice().sort(function (a, b) { return b.actors - a.actors; });
        return '<div class="mcol"><div class="mh"><b>' + esc(IDX.names[tac] || tac) + "</b><span>" + l.length + " techniques</span></div>" + l.map(function (t) { var a = t.actors / max; return '<a class="mt-c' + (t.hunt ? " hv" : "") + (set[t.id] ? " hit" : "") + '" href="#/hunts/' + esc(t.id) + '" style="background:rgba(255,46,63,' + (.05 + Math.sqrt(a) * .55) + ')" data-tip="' + esc(t.name + ": " + t.actors + " actors") + '">' + esc(t.name) + "<small>" + esc(t.id) + " · " + t.actors + "</small></a>"; }).join("") + "</div>";
      }).join("");
    }
    draw(); $("#mx-a").onchange = draw;
  }

  /* ---------- HUNTS ---------- */
  function hunts(arg) {
    var st = { q: "", tac: "", f: "", n: 80, s: "cover" };
    var rows = D.techniques.filter(function (t) { return t.hunt || ruleCount(t.id); });
    // Techniques seen in newly exploited vulnerabilities on the CISA list. This changes with every rebuild.
    var recent = {}; D.kev.forEach(function (k) { var t = k.tech; if (!t) return; var e = recent[t] || (recent[t] = { last: "", n30: 0 }); if ((k.added || "") > e.last) e.last = k.added || ""; if (k.days != null && k.days <= 30) e.n30++; });
    function rec(id) { return recent[id] || recent[String(id).split(".")[0]] || { last: "", n30: 0 }; }
    view.innerHTML = '<div class="ph"><h1>Hunt library</h1><p>' + fmt(D.summary.counts.hunt_templates) + " starter hunts we wrote in Microsoft Sentinel KQL and Google SecOps YARA-L, plus " + fmt((D.community.totals || {}).sigma_rules) + " Sigma rules and " + fmt((D.community.totals || {}).sentinel_rules) + " Sentinel analytic rules from the community, all mapped to ATT&amp;CK. Sigma converts to Splunk SPL, Elastic and more. Starter hunts are untested against a live tenant.</p></div>" +
      '<div class="filters"><input type="search" id="h-q" placeholder="Technique ID or name"><select id="h-t"><option value="">All tactics</option>' + D.tactics.map(function (t) { return '<option value="' + t.id + '">' + esc(t.name) + "</option>"; }).join("") + '</select><select id="h-f"><option value="">Any language</option><option value="kql">Has KQL</option><option value="yaral">Has YARA-L</option><option value="sigma">Has Sigma</option><option value="sentinel">Has Sentinel rules</option></select><select id="h-s" aria-label="Sort"><option value="cover">Best covered first</option><option value="recent">Recently exploited</option><option value="actors">Most used by actors</option><option value="az">Technique ID</option></select><span class="muted" id="h-c"></span></div><div class="tbl-wrap"><table><thead><tr><th>Technique</th><th>Tactic</th><th>KQL</th><th>YARA-L</th><th>Sigma</th><th>Sentinel</th><th>Actors</th></tr></thead><tbody id="h-b"></tbody></table></div><div class="pager"><button class="btn" id="h-more">Show more</button></div>';
    function draw() {
      var q = st.q.toLowerCase();
      var l = rows.filter(function (t) { var h = huntFor(t.id), r = rulesFor(t.id); return (!q || (t.id + " " + t.name).toLowerCase().indexOf(q) >= 0) && (!st.tac || t.tactics.indexOf(st.tac) >= 0) && (!st.f || (st.f === "kql" && h && h.kql) || (st.f === "yaral" && h && h.yaral) || (st.f === "sigma" && r.sigma_n) || (st.f === "sentinel" && r.sentinel_n)); });
      if (st.s === "recent") l.sort(function (a, b) { var x = rec(a.id), y = rec(b.id); return (y.last > x.last ? 1 : y.last < x.last ? -1 : 0) || y.n30 - x.n30 || b.actors - a.actors; });
      else if (st.s === "actors") l.sort(function (a, b) { return b.actors - a.actors || (b.hunt ? 1 : 0) - (a.hunt ? 1 : 0); });
      else if (st.s === "az") l.sort(function (a, b) { return a.id < b.id ? -1 : a.id > b.id ? 1 : 0; });
      else l.sort(function (a, b) { return (b.hunt ? 1 : 0) - (a.hunt ? 1 : 0) || ruleCount(b.id) - ruleCount(a.id) || b.actors - a.actors; });
      $("#h-c").textContent = fmt(l.length) + " techniques";
      $("#h-b").innerHTML = l.slice(0, st.n).map(function (t) { var h = huntFor(t.id), r = rulesFor(t.id); return '<tr data-tech="' + esc(t.id) + '" data-go><td><span class="mono" style="color:var(--y)">' + esc(t.id) + "</span> " + esc(t.name) + (rec(t.id).n30 ? ' <span class="pill red" data-tip="Seen in ' + rec(t.id).n30 + ' newly exploited vulnerabilities in the last 30 days">new ' + rec(t.id).n30 + "</span>" : "") + '</td><td class="muted">' + esc(t.tactics.map(function (x) { return IDX.names[x] || x; }).join(", ")) + "</td><td>" + (h && h.kql ? '<span style="color:var(--g)">✓</span>' : "") + "</td><td>" + (h && h.yaral ? '<span style="color:var(--g)">✓</span>' : "") + "</td><td>" + (r.sigma_n || "") + "</td><td>" + (r.sentinel_n || "") + "</td><td>" + t.actors + "</td></tr>"; }).join("");
      $("#h-more").style.display = l.length > st.n ? "" : "none";
    }
    draw();
    function bind(id, k) { $(id).oninput = $(id).onchange = function () { st[k] = this.value; st.n = 80; draw(); }; }
    bind("#h-q", "q"); bind("#h-t", "tac"); bind("#h-f", "f"); bind("#h-s", "s");
    $("#h-more").onclick = function () { st.n += 80; draw(); };
    if (arg) techDrawer(arg);
  }
  function techDrawer(id) {
    var t = IDX.tech[id]; if (!t) return;
    var h = huntFor(id), r = rulesFor(id), exact = h && h.id === id, acts = (IDX.techActors[id] || []).slice(0, 14);
    var tabs = [["kql", "KQL"], ["yaral", "YARA-L"], ["sigma", "Sigma (" + r.sigma_n + ")"], ["sentinel", "Sentinel (" + r.sentinel_n + ")"], ["conv", "Splunk and Elastic"]];
    var panes = {
      kql: h && h.kql ? (exact ? "" : '<p class="note">No exact starter for ' + esc(id) + ". Showing the parent technique " + esc(h.id) + ".</p>") + "<p><b>" + esc(h.name) + '</b></p><p class="muted">' + esc(h.note) + "</p>" + code(h.kql, "KQL") + '<p class="muted"><b>Expect false positives from:</b> ' + esc(h.false_positives) + "</p>" + '<p class="muted">Data: ' + esc((h.data_sources || []).join(", ")) + "</p>" : '<p class="muted">No starter KQL for this technique yet. Check the community rules.</p>',
      yaral: h && h.yaral ? code(h.yaral, "YARA-L") : '<p class="muted">No starter YARA-L for this technique yet.</p>',
      sigma: r.sigma.length ? '<p class="muted">Format: YAML. Sigma is a generic rule format that you convert for your own platform.</p>' + r.sigma.map(ruleRow).join("") + (r.sigma_n > r.sigma.length ? '<p class="muted mt">Showing the ' + r.sigma.length + " most severe of " + r.sigma_n + ".</p>" : "") + '<p class="muted">Rules from SigmaHQ, licensed under the Detection Rule License 1.1.</p>' : '<p class="muted">No Sigma rules are tagged with this technique.</p>',
      sentinel: r.sentinel.length ? '<p class="muted">Format: YAML analytic rule for Microsoft Sentinel. The detection itself is the KQL query inside the file.</p>' + r.sentinel.map(ruleRow).join("") + '<p class="muted">Rules from the Azure Sentinel repository (MIT).</p>' : '<p class="muted">No Sentinel analytic rules reference this technique.</p>',
      conv: "<p class=\"muted\">Native formats differ: Sigma and Sentinel rules are YAML files, Splunk detections are YAML files with the query written in SPL, and Elastic detection rules are TOML files with the query in KQL, EQL or ES|QL. KRYPTIK links Sigma and Sentinel rules and shows how to convert Sigma for Splunk and Elastic.</p><p>Sigma rules are written once and converted for other platforms with the open source <b>sigma-cli</b>. Typical commands, check its docs for your log sources:</p>" + code("pip install sigma-cli\nsigma plugin install splunk elasticsearch\n\n# Splunk SPL\nsigma convert -t splunk -p splunk_windows rule.yml\n\n# Elastic (Lucene or ES|QL)\nsigma convert -t lucene -p ecs_windows rule.yml\nsigma convert -t esql -p ecs_windows rule.yml", "shell") + "<p class=\"muted\">Download any rule from the Sigma tab, then run the command on it.</p>"
    };
    openDrawer('<div class="tags">' + t.tactics.map(function (x) { return pill(IDX.names[x] || x, "yel"); }).join("") + pill(t.actors + " actors", "blu") + "</div><h2>" + esc(id) + " " + esc(t.name) + '</h2><p class="muted">' + esc(t.desc) + '</p><div class="row">' + ext(t.url, "MITRE page", "btn") + "</div>" +
      '<div class="tabs" data-tabs>' + tabs.map(function (x, i) { return '<button class="' + (i === 0 ? "on" : "") + '" data-t="' + x[0] + '">' + esc(x[1]) + "</button>"; }).join("") + "</div>" + tabs.map(function (x, i) { return '<div data-pane="' + x[0] + '"' + (i ? " hidden" : "") + ">" + panes[x[0]] + "</div>"; }).join("") +
      (acts.length ? "<section><h4>Actors known to use it</h4><div class=\"tags\">" + acts.map(function (a) { return pill(a.name, "blu", "#/actors/" + a.id); }).join("") + "</div></section>" : ""), "#/hunts/" + id);
  }

  /* ---------- ABOUT ---------- */
  function about() {
    var s = D.summary;
    view.innerHTML = '<div class="ph"><h1>Sources and method</h1><p>KRYPTIK only republishes what public sources allow, links back to everything, and says how each number is made.</p></div>' +
      '<div class="grid g2"><div class="card"><header><h2>Indicator feeds</h2></header>' + s.feeds.map(function (f) { return '<div class="rule"><span class="pill ' + (f.ok ? "grn" : "red") + '">' + (f.ok ? "ok" : "down") + "</span><b>" + ext(f.url, esc(f.name), "") + "</b><small>" + fmt(f.count) + " · " + esc(f.license || "") + "</small></div>"; }).join("") + '</div><div class="card"><header><h2>News and research feeds</h2></header>' + (s.news_sources || []).map(function (f) { return '<div class="rule"><span class="pill ' + (f.ok && f.count ? "grn" : f.ok ? "yel" : "red") + '">' + (f.ok ? (f.count ? "ok" : "quiet") : "down") + "</span><b>" + ext(f.url, esc(f.name), "") + "</b><small>" + esc(f.group) + " · " + f.count + "</small></div>"; }).join("") + '<p class="muted" style="margin-top:10px">Quiet means no new posts in the last 14 days. It is not an error.</p></div></div><div id="ks-host"></div>' +
      '<div class="grid g2 mt"><div class="card"><header><h2>How scores work</h2></header><p class="muted">Each indicator source has a weight for how reliable its listings are. Sources are combined as independent evidence, so two agreeing sources beat one. When an indicator drops out of every feed its score decays (half life 14 days for IPs, 7 for URLs, 90 for netblocks) and then expires. A single weak source never publishes alone.</p><p class="muted mt">Vulnerability priority is 60% of the FIRST EPSS percentile, plus 25 if CISA reports ransomware use, plus 15 if added in the last 30 days, capped at 100.</p></div>' +
      '<div class="card"><header><h2>What to keep in mind</h2></header><p class="muted">Starter hunts are untested against a live tenant and field names differ per environment. Actor industries and origin are read from MITRE wording and are not ground truth. A listed indicator is a lead, not proof. Patch steps combine the CISA required action with generic hardening and never replace the vendor advisory. KRYPTIK does not flag zero days because no public feed states it reliably.</p><p class="muted mt">Signing in only personalises this page in your browser. The data is public and there is nothing private behind the login.</p></div></div>';
    view.insertAdjacentHTML("beforeend", '<div class="card mt"><header><h2>Live threat map: sources and credits</h2></header><p class="muted">Reports come from public news and advisory feeds, each linked to its source. Claims by criminals are labelled as claims. Counts and shapes come from these sources:</p><ul class="l"><li><a href="https://www.ransomware.live/" target="_blank" rel="noopener noreferrer">Source: Ransomware.live</a> (claim counts only, no victim names)</li><li><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer">CISA Known Exploited Vulnerabilities</a></li><li><a href="https://www.first.org/epss" target="_blank" rel="noopener noreferrer">FIRST EPSS</a> and <a href="https://nvd.nist.gov/" target="_blank" rel="noopener noreferrer">NVD</a> (exploit probability and flaw facts)</li><li><a href="https://oag.ca.gov/privacy/databreach/list" target="_blank" rel="noopener noreferrer">California Attorney General</a> breach notices and <a href="https://www.sec.gov/edgar/search/" target="_blank" rel="noopener noreferrer">SEC EDGAR</a> 8-K Item 1.05 filings</li><li><a href="https://radar.cloudflare.com/" target="_blank" rel="noopener noreferrer">Cloudflare Radar</a> (DDoS by target country, CC BY-NC 4.0)</li><li><a href="https://attack.mitre.org/" target="_blank" rel="noopener noreferrer">MITRE ATT&amp;CK</a> (group home countries and techniques)</li><li>Map shapes: Natural Earth (public domain) via world-atlas (ISC)</li></ul><p class="muted">Licences: Cloudflare Radar data is CC BY-NC 4.0 (non commercial, with credit). Ransomware.live counts are used with credit and never include victim names.</p><p class="muted"><b>Why the map does not predict.</b> A simple forecast of which sector is hit next was no better than chance on 2026 Australian data, so Early warning shows confirmed signals and exploit probability, not predictions.</p></div>');
    view.insertAdjacentHTML("beforeend", '<div class="card mt"><header><h2>Outages: where the status comes from</h2></header><p class="muted">Each service is read from its own public status feed: Statuspage for most, Google Cloud and Google Workspace status pages, the AWS Health feed, and Azure and Cloudflare through a job that runs every 5 minutes because their feeds cannot be read from a browser. A feed that lists only open incidents shows no history. An outage is not proof of an attack. Microsoft 365 is not listed because it has no public status feed.</p></div>');
    var kh = $("#ks-host"); if (kh && window.KSources) { var drawKs = function () { kh.innerHTML = KSources.panel(D); }; drawKs(); KSources.mount(kh, D, drawKs); }
  }

  /* Data health: when each source last worked, in plain words. Reads only files the site already has. */
  function health() {
    var s = D.summary, n = D.news || { items: [], sources: [] }, srcs = n.sources || [], feeds = s.feeds || [];
    function age(iso) { return iso ? ago(iso) : "unknown"; }
    function stale(iso, hours) { return iso ? (Date.now() - new Date(iso).getTime()) / 36e5 > hours : true; }
    var feedsDown = feeds.filter(function (f) { return !f.ok; }).length, srcDown = srcs.filter(function (x) { return !x.ok; }).length;
    var quiet = srcs.filter(function (x) { return x.ok && !x.count; });
    var okAll = !feedsDown && !srcDown && !stale(s.generated, 3) && !stale(n.generated, 1);
    var head = '<div class="ph"><h1>Data health</h1><p>When each source last worked. A source that fails keeps its last good copy, so the site never goes blank, but you can see here that it is old.</p></div>';
    var top = '<div class="grid g4">' +
      '<div class="card"><header><h2>Overall</h2></header><p><span class="pill ' + (okAll ? "grn" : "red") + '">' + (okAll ? "all sources working" : "needs a look") + "</span></p><p class=\"muted\">" + (feedsDown + srcDown) + " source" + (feedsDown + srcDown === 1 ? "" : "s") + " failed on the last run.</p></div>" +
      '<div class="card"><header><h2>Full build</h2></header><p><b>' + esc(age(s.generated)) + '</b></p><p class="muted">Indicators, vulnerabilities, actors, rules and breaches. Runs every hour.</p></div>' +
      '<div class="card"><header><h2>Live news</h2></header><p><b>' + esc(age(n.generated)) + '</b></p><p class="muted">News and alerts. Runs every 5 minutes.</p></div>' +
      '<div class="card"><header><h2>Reference data</h2></header><p class="muted">CISA exploited list ' + esc(s.kev_version || "unknown") + '<br>MITRE ATT&amp;CK ' + esc(s.attack_version || "unknown") + "</p></div></div>";
    var fRows = feeds.map(function (f) { return '<div class="rule"><span class="pill ' + (f.ok ? "grn" : "red") + '">' + (f.ok ? "ok" : "down") + "</span><b>" + ext(f.url, esc(f.name), "") + "</b><small>" + fmt(f.count) + " entries. Fetched " + esc(age(f.fetched)) + ". " + esc(f.kind) + "</small></div>"; }).join("");
    var sRows = srcs.map(function (x) { return '<div class="rule"><span class="pill ' + (!x.ok ? "red" : x.count ? "grn" : "blu") + '">' + (!x.ok ? "down" : x.count ? "ok" : "quiet") + "</span><b>" + ext(x.url, esc(x.name), "") + "</b><small>" + esc(x.group || "") + ". " + fmt(x.count || 0) + ((x.count || 0) === 1 ? " story" : " stories") + " in the current window</small></div>"; }).join("");
    view.innerHTML = head + top +
      '<div class="grid g2 mt"><div class="card"><header><h2>Indicator feeds (' + feeds.length + ")</h2></header>" + fRows + "</div>" +
      '<div class="card"><header><h2>News sources (' + srcs.length + ")</h2></header><p class=\"muted\">" + (quiet.length ? "Quiet means the source loaded fine but published nothing new lately: " + esc(quiet.map(function (q) { return q.name; }).join(", ")) + "." : "Every source has stories in the current window.") + "</p>" + sRows + "</div></div>" +
      '<div class="card mt"><header><h2>How to read this</h2></header><p class="muted"><b>ok</b> means the last download worked and gave data. <b>quiet</b> means it worked but had nothing new. <b>down</b> means the last download failed and the previous copy is shown instead. Some lists, such as the CISA catalogue, only change daily, so old does not always mean broken. Detection rules (' + fmt((s.counts || {}).rules || 0) + ") and breaches are rebuilt from their source repositories on every full build.</p></div>";
  }

  var VIEWS = {
    outages: function () { Outages.render({ view: view, drawer: openDrawer }); },
    map: function () { view.innerHTML = '<iframe class="mapframe" src="map.html?embed=1" title="Live threat map" loading="eager"></iframe>'; var fr = view.querySelector(".mapframe"); fr.onload = function () { fr.classList.add("ready"); }; },
    overview: overview, feed: function (a) { return a && a.indexOf("incidents") === 0 ? incidents() : feed(); }, actors: function (a) { return a ? actorPage(a) : actors(); }, vulns: vulns, iocs: iocs, matrix: matrix, hunts: hunts, about: about, health: health,
    osint: function (arg) { Osint.render(arg, { D: D, view: view }); },
    breaches: function (arg) { Breaches.render({ D: D, view: view, arg: arg, drawer: openDrawer }); },
    rules: function (arg) { Rules.render({ D: D, view: view, arg: arg }); },
    myfeed: function () { MyFeed.render({ D: D, view: view }); },
    risk: function () { Risk.render({ D: D, IDX: IDX, view: view }); },
    integrate: function () { Integrate.render({ D: D, view: view }); },
    lookup: function (arg) { Lookup.render(arg, { D: D, IDX: IDX, view: view }); },
    coverage: function () { Coverage.render({ D: D, IDX: IDX, view: view, toast: toast, download: download }); }
  };

  /* ---------- search ---------- */
  var q = $("#q"), res = $("#results"), sel = -1;
  function row(k, t, h, s, extra) { return '<a href="' + esc(h) + '"' + (extra || "") + '><span class="k">' + esc(k) + "</span><span>" + esc(t) + "</span><small>" + esc(s || "") + "</small></a>"; }
  q.addEventListener("input", function () {
    var raw = q.value.trim(), t = raw.toLowerCase(); sel = -1;
    if (!raw) { res.hidden = true; return; }
    if (t.length < 2) { res.hidden = true; return; }
    var out = [], c = window.Lookup ? Lookup.classify(raw) : { type: "text" };
    var pre = "";
    if (/^(ip|domain|url|port|cidr)$/.test(c.type)) pre = row("Look up", c.type === "ip" ? c.v + (c.port ? " port " + c.port : "") : c.v, "#/lookup/" + encodeURIComponent(raw), c.type === "ip" ? "ports, owner, reputation" : c.type === "port" ? "what it is and who uses it" : "reputation, DNS");
    var tn = t.replace(/\s+/g, "");
    for (var i = 0; i < IDX.search.length && out.length < 12; i++) { var xx = IDX.search[i].x; if (xx.indexOf(t) >= 0 || xx.replace(/\s+/g, "").indexOf(tn) >= 0) out.push(IDX.search[i]); }
    if (out.length < 12) { for (var j = 0; j < D.iocs.length && out.length < 12; j++) if (D.iocs[j].v.indexOf(t) >= 0) out.push({ k: "Indicator", t: D.iocs[j].v, h: "#/iocs", s: D.iocs[j].b, ioc: D.iocs[j].t + "|" + D.iocs[j].v }); }
    var all = c.type === "text" || out.length ? row("All results", "See everything for \u201c" + raw + "\u201d", "#/lookup/" + encodeURIComponent(raw), "actors, CVEs, news") : "";
    res.innerHTML = (pre + out.map(function (r) { return row(r.k, r.t, r.ext ? safeUrl(r.h) : r.h, r.s, (r.ext ? ' target="_blank" rel="noopener noreferrer"' : "") + (r.ioc ? ' data-ioc="' + esc(r.ioc) + '"' : "")); }).join("") + all) || '<div class="empty">No matches.</div>';
    res.hidden = false;
  });
  q.addEventListener("keydown", function (e) {
    var a = $$("a", res); if (e.key === "Escape") { res.hidden = true; q.blur(); return; }
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); sel = (sel + (e.key === "ArrowDown" ? 1 : -1) + a.length) % a.length; a.forEach(function (x, i) { x.classList.toggle("sel", i === sel); }); }
    if (e.key === "Enter" && !a.length && q.value.trim()) { location.hash = "#/lookup/" + encodeURIComponent(q.value.trim()); res.hidden = true; return; }
    if (e.key === "Enter" && a.length) { var t = a[sel < 0 ? 0 : sel]; if (t.target === "_blank") window.open(t.href, "_blank", "noopener"); else t.click(); }
  });
  document.addEventListener("click", function (e) { if (!e.target.closest(".search") || e.target.closest("#results a")) res.hidden = true; });
  addEventListener("keydown", function (e) { if (e.key === "/" && !/INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName) && USER) { e.preventDefault(); q.focus(); } if (e.key === "Escape") closeDrawer(); });

  /* ---------- global delegation ---------- */
  document.addEventListener("click", function (e) {
    var t = e.target;
    var go = t.closest("[data-go]");
    if (go) {
      if (go.dataset.vuln) { vulnDrawer(go.dataset.vuln); return; }
      if (go.dataset.tech) { techDrawer(go.dataset.tech); return; }
      if (go.dataset.ioc) { iocDrawer(go.dataset.ioc); return; }
      if (go.dataset.go && go.dataset.go.charAt(0) === "#") { location.hash = go.dataset.go; return; }
    }
    var io = t.closest("a[data-ioc]"); if (io) { e.preventDefault(); res.hidden = true; q.value = ""; iocDrawer(io.dataset.ioc); return; }
    if (t.closest("[data-close]")) closeDrawer();
    var cp = t.closest("[data-copy]"); if (cp) { var pre = cp.parentNode.querySelector("pre"); if (!pre) return; var txt = pre.textContent; (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject()).then(function () { toast("Copied"); }, function () { toast("Select the text and copy it"); }); return; }
    var tb = t.closest("[data-tabs] button"); if (tb) { var box = tb.closest("[data-tabs]"); $$("button", box).forEach(function (b) { b.classList.toggle("on", b === tb); }); var par = box.parentNode; $$("[data-pane]", par).forEach(function (p) { p.hidden = p.dataset.pane !== tb.dataset.t; }); return; }
    var cv = t.closest("[data-copyv]"); if (cv) { var vv = cv.getAttribute("data-copyv"); (navigator.clipboard ? navigator.clipboard.writeText(vv) : Promise.reject()).then(function () { cv.textContent = "Copied"; }).catch(function () { cv.textContent = vv; }); }
    if (t.closest("#menu")) $("#side").classList.toggle("open");
    else if ($("#side").classList.contains("open") && !t.closest("#side")) $("#side").classList.remove("open");
    if (t.closest("#collapse")) { var c = document.body.classList.toggle("mini"); try { localStorage.setItem("kryptik_mini", c ? "1" : ""); } catch (x) { } }
  });
  document.addEventListener("click", function (e) { var a = e.target.closest("a[href^='#/']"); if (a && !$("#drawer").hidden && !a.closest(".results")) { closeDrawer(true); } });

  /* ---------- boot ---------- */
  function fetchAll() { return Promise.all([load("data/summary.json", null), load("data/news.json", { items: [], sources: [] }), load("data/kev.json", []), load("data/actors.json", []), load("data/techniques.json", []), load("data/tactics.json", []), load("data/hunts.json", { techniques: {}, ioc: {} }), load("data/community.json", { totals: {}, by_technique: {} }), load("data/iocs.json", [])]); }
  function setD(r) { D = { summary: r[0], news: r[1], kev: r[2], actors: r[3], techniques: r[4], tactics: r[5], hunts: r[6], community: r[7], iocs: r[8] }; }
  fetchAll().then(function (r) {
    if (!r[0]) { document.body.insertAdjacentHTML("beforeend", '<p style="position:fixed;z-index:99;left:0;right:0;top:40%;text-align:center">KRYPTIK could not load its data. Check your connection and reload.</p>'); return; }
    setD(r);
    index(); initLogin();
    try { if (localStorage.getItem("kryptik_mini")) document.body.classList.add("mini"); } catch (x) { }
    $$("#nav a").forEach(function (l) { l.title = l.textContent; });
    var rb = $("#refresh");
    function age() { rb.title = "Data from " + ago(D.summary.generated) + ". Click to refresh."; }
    age(); setInterval(age, 60000);
    rb.onclick = function () {
      if (rb.classList.contains("spin")) return; rb.classList.add("spin");
      fetchAll().then(function (r) { if (r[0]) { setD(r); index(); route(); age(); toast("Refreshed. Data from " + ago(D.summary.generated)); } else toast("Could not refresh"); }).then(function () { rb.classList.remove("spin"); });
    };
    var u = loadUser(); if (u) { USER = u; enter(u, true); }
    startLive();
    setTimeout(function () { if (window.Osint) Osint.watchTick(); }, 9000);
  });

  /* ---------- live news: the server checks every ten minutes, this page checks every minute ---------- */
  var LIVE_URL = "https://raw.githubusercontent.com/areeebs/kryptik/live/news.json";
  var DIRECT = [["darkreading", "https://www.darkreading.com/rss.xml"], ["s1", "https://www.sentinelone.com/labs/feed/"], ["securelist", "https://securelist.com/feed/"], ["eset", "https://www.welivesecurity.com/en/rss/feed/"]];
  var LIVE = { checked: 0 };
  function newestStory() { var b = null; ((D.news && D.news.items) || []).forEach(function (n) { if (!b || n.d > b.d) b = n; }); return b; }
  function tickerTick() {
    var el = $("#ticker"), n = newestStory(); if (!el || !n) return;
    if (el.getAttribute("data-id") !== n.id) { el.setAttribute("data-id", n.id); el.innerHTML = '<span class="live-dot"><i></i></span><span class="tk">Newest</span><a href="' + esc(safeUrl(n.u)) + '" target="_blank" rel="noopener noreferrer">' + esc(n.t) + '</a><span class="tk" data-age></span>'; }
    var sec = Math.max(0, Math.round((Date.now() - Date.parse(n.d)) / 1000)), age = sec < 60 ? sec + " s" : sec < 3600 ? Math.floor(sec / 60) + " min " + (sec % 60) + " s" : ago(n.d).replace(" ago", "");
    el.querySelector("[data-age]").textContent = age + " ago" + (LIVE.checked ? ". Checked " + Math.round((Date.now() - LIVE.checked) / 1000) + " s ago" : "");
  }
  function liveToast(m) { if (Settings.prefs().toasts) toast(m); Settings.notify("KRYPTIK", m); }
  function startLive() {
    var busy = false, extra = [];
    if (window.KSources) KSources.start(function () { index(); tickerTick(); if ((cur === "feed" || cur === "overview") && window.scrollY < 120 && $("#drawer").hidden && !/INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName)) route(); });
    function key(u) { return String(u || "").replace(/[?#].*$/, "").replace(/\/+$/, "").toLowerCase(); }
    function have() { var h = {}; ((D.news && D.news.items) || []).forEach(function (n) { h[key(n.u)] = 1; h[n.id] = 1; }); return h; }
    function apply(fresh) {
      index(); tickerTick();
      if (!fresh.length) return;
      var idle = window.scrollY < 120 && !/INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName) && $("#drawer").hidden;
      var wt = wlGet(); if (wt.length) fresh.filter(function (n) { return wlStory(n, wt); }).slice(0, 3).forEach(function (n) { liveToast("Watchlist, " + wlStory(n, wt) + ": " + n.t.slice(0, 80)); });
      var msg = fresh.length + " new " + (fresh.length > 1 ? "stories" : "story");
      if (idle && (cur === "overview" || cur === "feed" || cur === "risk")) { route(); liveToast(msg + ": " + fresh[0].t.slice(0, 70)); }
      else liveToast(msg + ". Press refresh to see " + (fresh.length > 1 ? "them" : "it") + ".");
    }
    function pollBranch() {
      if (busy || document.hidden || !USER) return; busy = true;
      fetch(LIVE_URL + "?m=" + Math.floor(Date.now() / 30000), { cache: "no-store" }).then(function (r) { return r.ok ? r.json() : (LIVE.errs = (LIVE.errs || 0) + 1, null); }).then(function (j) {
        LIVE.checked = Date.now();
        if (!j || !Array.isArray(j.items) || !j.generated || j.generated <= (D.news.generated || "")) return;
        var h = have(), fresh = j.items.filter(function (n) { return !h[n.id] && !h[key(n.u)] && (!window.KSources || KSources.enabled(n.s)); });
        var inJ = {}; j.items.forEach(function (n) { inJ[key(n.u)] = 1; });
        extra = extra.filter(function (n) { return !inJ[key(n.u)]; });
        D.news = j; D.news.items = extra.concat(j.items);
        apply(fresh);
      }).catch(function () { }).then(function () { busy = false; });
    }
    function parseFeed(txt, src) {
      var d = new DOMParser().parseFromString(txt, "text/xml"); if (d.querySelector("parsererror")) return [];
      return [].slice.call(d.querySelectorAll("item, entry")).slice(0, 6).map(function (n) {
        var l = n.querySelector("link"), href = l ? (l.getAttribute("href") || l.textContent || "").trim() : "", dt = n.querySelector("pubDate, published, updated"), when = dt ? new Date(dt.textContent) : null;
        var title = ((n.querySelector("title") || {}).textContent || "").trim(), desc = ((n.querySelector("description, summary") || {}).textContent || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 280);
        if (!href || !title || !when || isNaN(when) || when.getTime() > Date.now() + 36e5 || Date.now() - when.getTime() > 864e5) return null;
        var id = "l"; for (var i = 0, str = key(href); i < str.length; i++) id += (str.charCodeAt(i) * (i + 7)) % 36 .toString(36);
        return { id: id.slice(0, 11), s: src, t: title, u: href, d: when.toISOString(), x: desc, c: uniqCves(title + " " + desc), a: [], co: [], "in": [] };
      }).filter(Boolean);
    }
    function uniqCves(t) { var o = {}; (t.match(/CVE-\d{4}-\d{4,}/gi) || []).forEach(function (c) { o[c.toUpperCase()] = 1; }); return Object.keys(o); }
    function pollDirect() {
      if (document.hidden || !USER) return;
      Promise.all(DIRECT.map(function (f) { return fetch(f[1], { cache: "no-store" }).then(function (r) { return r.ok ? r.text() : ""; }).then(function (t) { return t ? parseFeed(t, f[0]) : []; }).catch(function () { return []; }); })).then(function (lists) {
        LIVE.checked = Date.now();
        var h = have(), fresh = []; lists.forEach(function (l) { l.forEach(function (n) { if (!h[n.id] && !h[key(n.u)] && (!window.KSources || KSources.enabled(n.s))) { h[n.id] = h[key(n.u)] = 1; fresh.push(n); } }); });
        if (!fresh.length) return; fresh.sort(function (a, b) { return a.d < b.d ? 1 : -1; });
        extra = fresh.concat(extra).slice(0, 40); D.news.items = fresh.concat(D.news.items); apply(fresh);
      });
    }
    var ALERTS_URL = "https://raw.githubusercontent.com/areeebs/kryptik/live/alerts.json";
    function seenGet() { try { return JSON.parse(localStorage.getItem("kryptik_seen") || "null"); } catch (e) { return null; } }
    function pollAlerts() {
      if (document.hidden || !USER) return;
      fetch(ALERTS_URL + "?m=" + Math.floor(Date.now() / 30000), { cache: "no-store" }).then(function (r) { return r.ok ? r.json() : (LIVE.errs = (LIVE.errs || 0) + 1, null); }).then(function (j) {
        if (!j || !Array.isArray(j.kev)) return; LIVE.checked = Date.now();
        var seen = seenGet(), first = !seen; seen = seen || { kev: [], patch: "" };
        var known = {}; (D.kev || []).forEach(function (k) { known[k.id] = 1; }); seen.kev.forEach(function (k) { known[k] = 1; });
        var fresh = j.kev.filter(function (k) { return !known[k.id]; });
        if (!first) {
          var wt2 = wlGet(); if (wt2.length) fresh.forEach(function (k) { var w = wlHit(k.id + " " + k.vendor + " " + k.product, wt2); if (w) liveToast("Watchlist, " + w + ": new exploited vulnerability " + k.id + ", " + (k.vendor + " " + k.product).trim()); });
          fresh.slice(0, 3).forEach(function (k) { liveToast("New exploited vulnerability: " + k.id + ", " + (k.vendor + " " + k.product).trim() + (k.ransom ? ". Used in ransomware." : "")); });
          if (fresh.length > 3) liveToast(fresh.length - 3 + " more exploited vulnerabilities added by CISA.");
          if (j.patch && j.patch.id && j.patch.id !== seen.patch && seen.patch) liveToast("Microsoft Patch Tuesday is out: " + j.patch.title);
        }
        j.kev.forEach(function (k) { if (seen.kev.indexOf(k.id) < 0) seen.kev.push(k.id); }); seen.kev = seen.kev.slice(-200);
        if (j.patch && j.patch.id) seen.patch = j.patch.id;
        try { localStorage.setItem("kryptik_seen", JSON.stringify(seen)); } catch (e) { }
      }).catch(function () { });
    }
    /* If a source starts refusing us (busy or rate limited), wait longer before asking again instead of hammering it. */
    function polite(fn, every) { var fails = 0, skip = 0; setInterval(function () { if (skip > 0) { skip--; return; } var before = LIVE.errs || 0; fn(); setTimeout(function () { if ((LIVE.errs || 0) > before) { fails = Math.min(fails + 1, 5); skip = Math.pow(2, fails) - 1; } else fails = 0; }, 8000); }, every + Math.floor(Math.random() * 4000)); }
    polite(pollAlerts, 30000); setTimeout(pollAlerts, 4000);
    polite(pollBranch, 30000); polite(pollDirect, 60000);
    setInterval(tickerTick, 1000);
    setInterval(function () { [].forEach.call(document.querySelectorAll("[data-ago]"), function (e) { e.textContent = ago(e.getAttribute("data-ago")); }); }, 15000);
    document.addEventListener("visibilitychange", function () { if (!document.hidden) { pollBranch(); pollDirect(); } });
    setTimeout(pollBranch, 3000); setTimeout(pollDirect, 6000);
  }
})();
