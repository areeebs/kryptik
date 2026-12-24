/* KRYPTIK profile menu and settings. Preferences live only in this browser. */
(function () {
  "use strict";
  var G = window, KEY = "kryptik_prefs";
  var ACCENTS = { red: ["#ff2e3f", "Red"], blue: ["#3f8cff", "Blue"], amber: ["#f2b230", "Amber"], green: ["#34c77b", "Green"], purple: ["#b46bff", "Purple"], pink: ["#ff7ab6", "Pink"] };
  var DEF = { theme: "dark", accent: "red", size: 100, dense: false, calm: false, toasts: true, desktop: false, lang: "en" };
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; }); }
  function load() { var p = {}; try { p = JSON.parse(localStorage.getItem(KEY) || "{}") || {}; } catch (e) { } var o = {}; Object.keys(DEF).forEach(function (k) { o[k] = p[k] === undefined ? DEF[k] : p[k]; }); return o; }
  var P = load();
  function save() { try { localStorage.setItem(KEY, JSON.stringify(P)); localStorage.setItem("kryptik_calm", P.calm ? "1" : ""); } catch (e) { } }
  function sysDark() { return !G.matchMedia || G.matchMedia("(prefers-color-scheme: dark)").matches; }
  function apply() {
    var d = document.documentElement, th = P.theme === "system" ? (sysDark() ? "dark" : "light") : P.theme;
    d.setAttribute("data-theme", th);
    var a = ACCENTS[P.accent] || ACCENTS.red; d.style.setProperty("--y", a[0]); d.style.setProperty("--accent", a[0]);
    d.style.setProperty("--ui-zoom", String(P.size / 100));
    document.body && document.body.classList.toggle("dense", !!P.dense);
    document.body && document.body.classList.toggle("calm", !!P.calm);
  }
  apply(); document.addEventListener("DOMContentLoaded", apply);
  if (G.matchMedia) { try { G.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", function () { if (P.theme === "system") apply(); }); } catch (e) { } }

  /* ---------- profile menu ---------- */
  var menu = null, modal = null;
  function closeMenu() { if (menu) { menu.remove(); menu = null; } }
  function initials(u) { return (u.name || "G").trim().charAt(0).toUpperCase(); }
  function avatar(u) { return u.picture && /^https:\/\//.test(u.picture) ? '<img alt="" referrerpolicy="no-referrer" src="' + esc(u.picture) + '">' : esc(initials(u)); }
  function mount(host, user, h) {
    var u = user || {}, google = u.provider === "google", named = google || u.provider === "local", first = (u.name || "Guest").trim().split(/\s+/)[0];
    host.innerHTML = '<button class="pbtn" id="pbtn" type="button" aria-haspopup="menu" aria-expanded="false"><span class="av">' + avatar(u) + '</span>' + (named ? '<span class="nm">' + esc(first) + "</span>" : "") + '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button>';
    var btn = host.querySelector("#pbtn");
    btn.onclick = function (e) {
      e.stopPropagation(); if (menu) return closeMenu();
      menu = document.createElement("div"); menu.className = "pmenu"; menu.setAttribute("role", "menu");
      var items = [["settings", "Settings", '<circle cx="12" cy="12" r="3"/><path d="M19 12a7 7 0 0 0-.1-1.2l2-1.5-2-3.4-2.3.9a7 7 0 0 0-2-1.2L14.2 3h-4l-.4 2.6a7 7 0 0 0-2 1.2l-2.3-.9-2 3.4 2 1.5a7 7 0 0 0 0 2.4l-2 1.5 2 3.4 2.3-.9a7 7 0 0 0 2 1.2l.4 2.6h4l.4-2.6a7 7 0 0 0 2-1.2l2.3.9 2-3.4-2-1.5c.1-.4.1-.8.1-1.2z"/>'], ["language", "Language", '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>'], ["help", "Help", '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 .9-1 1.7M12 17h.01"/>'], ["feedback", "Send feedback", '<path d="M4 5h16v11H9l-5 4z"/>']];
      menu.innerHTML = '<div class="pm-head">' + (u.email ? esc(u.email) : esc(u.name || "Guest")) + (u.email ? "" : (u.provider === "guest" ? '<div class="pm-sub">Browsing as a guest</div>' : "")) + "</div>" +
        items.map(function (it) { return '<button role="menuitem" data-pm="' + it[0] + '" type="button"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + it[2] + "</svg>" + it[1] + "</button>"; }).join("") + '<div class="pm-sep"></div><button role="menuitem" data-pm="logout" type="button"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 4H5v16h4M16 8l4 4-4 4M20 12H9"/></svg>' + (named || u.provider === "guest" ? "Log out" : "Sign in") + "</button>";
      host.appendChild(menu); btn.setAttribute("aria-expanded", "true");
      menu.onclick = function (ev) {
        var b = ev.target.closest("[data-pm]"); if (!b) return; var a = b.getAttribute("data-pm"); closeMenu(); btn.setAttribute("aria-expanded", "false");
        if (a === "settings") open("appearance", user, h); else if (a === "language") open("language", user, h); else if (a === "help") help();
        else if (a === "feedback") window.open("https://github.com/areeebs/kryptik/issues/new", "_blank", "noopener"); else if (a === "logout") h.signOut();
      };
    };
    if (!mount.bound) { mount.bound = true; document.addEventListener("click", function (e) { if (menu && !e.target.closest(".pmenu")) { closeMenu(); var b = document.getElementById("pbtn"); if (b) b.setAttribute("aria-expanded", "false"); } }); document.addEventListener("keydown", function (e) { if (e.key === "Escape") { closeMenu(); closeModal(); } }); }
  }

  /* ---------- modal ---------- */
  function closeModal() { if (modal) { modal.remove(); modal = null; document.body.style.overflow = ""; } }
  function shell(title, bodyHtml) {
    closeModal(); modal = document.createElement("div"); modal.className = "kmodal";
    modal.innerHTML = '<div class="kscrim" data-x></div><div class="kbox" role="dialog" aria-modal="true" aria-label="' + esc(title) + '">' + bodyHtml + "</div>"; document.body.appendChild(modal); document.body.style.overflow = "hidden";
    modal.addEventListener("click", function (e) { if (e.target.closest("[data-x]")) closeModal(); }); return modal;
  }
  function help() {
    shell("Help", '<div class="khead"><h2>Help</h2><button class="kx" data-x type="button" aria-label="Close">✕</button></div><div class="kbody" style="display:block;padding:22px 26px"><h3>Quick tips</h3><ul class="klist"><li>Press <b>/</b> anywhere to search actors, vulnerabilities, techniques, indicators and news.</li><li>Type an IP address, domain or port in the search box to get a full lookup.</li><li>Click a month on the forecast chart to see what CISA added then.</li><li>The OSINT section in the sidebar has tools for domains, networks, email, breaches and files.</li><li>My feed lets you build your own page of widgets, with your own RSS feeds.</li></ul><h3>Good to know</h3><ul class="klist"><li>Data comes from public feeds and refreshes every few minutes for news and every three hours for vulnerabilities.</li><li>A clean result never proves something is safe.</li></ul><p style="margin-top:14px"><a class="btn" target="_blank" rel="noopener noreferrer" href="https://github.com/areeebs/kryptik">Project on GitHub</a> <a class="btn" target="_blank" rel="noopener noreferrer" href="https://github.com/areeebs/kryptik/issues/new">Report a problem</a></p></div>');
  }
  var SECTIONS = [["appearance", "Appearance"], ["notifications", "Notifications"], ["language", "Language"], ["privacy", "Privacy"]];
  function seg(name, opts, val) { return '<div class="kseg" role="group">' + opts.map(function (o) { return '<button type="button" data-set="' + name + '" data-v="' + esc(o[0]) + '"' + (String(val) === String(o[0]) ? ' class="on"' : "") + ">" + esc(o[1]) + "</button>"; }).join("") + "</div>"; }
  function sw(name, on) { return '<button type="button" class="ksw' + (on ? " on" : "") + '" data-toggle="' + name + '" role="switch" aria-checked="' + (on ? "true" : "false") + '"><i></i></button>'; }
  function row(title, sub, ctl) { return '<div class="krow"><div><div class="kt">' + title + "</div>" + (sub ? '<div class="ks">' + sub + "</div>" : "") + "</div><div>" + ctl + "</div></div>"; }
  function stored() { var items = []; try { for (var i = 0; i < localStorage.length; i++) { var k = localStorage.key(i); if (k && k.indexOf("kryptik_") === 0) items.push([k, (localStorage.getItem(k) || "").length]); } } catch (e) { } return items; }
  var LABEL = { kryptik_user: "Your sign-in details", kryptik_prefs: "These settings", kryptik_feed2: "My feed boards", kryptik_feed: "Older My feed layout", kryptik_watch: "Daily watch domains and alerts", kryptik_cov: "Imported detection rules (My coverage)", kryptik_lang: "Preferred query language", kryptik_mini: "Sidebar state", kryptik_calm: "Reduced motion flag" };
  function pane(sec, user) {
    var u = user || {};
    if (sec === "appearance") return '<h3 class="kh">Appearance</h3>' + row("Theme", "Dark suits the data best. Light is still in beta, so a few charts may look rough.", seg("theme", [["dark", "Dark"], ["midnight", "Midnight"], ["light", "Light"], ["system", "System"]], P.theme)) +
      row("Accent colour", "Used for buttons, highlights and the active menu item.", '<div class="kdots">' + Object.keys(ACCENTS).map(function (k) { return '<button type="button" class="kdot' + (P.accent === k ? " on" : "") + '" data-set="accent" data-v="' + k + '" style="background:' + ACCENTS[k][0] + '" aria-label="' + ACCENTS[k][1] + '" title="' + ACCENTS[k][1] + '"></button>'; }).join("") + "</div>") +
      row("Text size", "Makes everything on the page larger or smaller.", seg("size", [[92, "Small"], [100, "Default"], [110, "Large"], [120, "Larger"]], P.size)) +
      row("Spacing", "Compact fits more on screen.", seg("dense", [[false, "Comfortable"], [true, "Compact"]], P.dense)) +
      row("Reduce motion", "Turns off animation, including the moving logo.", sw("calm", P.calm));
    if (sec === "notifications") return '<h3 class="kh">Notifications</h3>' + row("In-page alerts", "A small notice when new stories arrive while you are on the site.", sw("toasts", P.toasts)) +
      row("Desktop alerts", "A system notification when something new arrives and this tab is in the background. Your browser asks permission.", sw("desktop", P.desktop)) + '<p class="ks" style="margin-top:14px">Email alerts need a subscription. Use the sign-up on the Integrations page.</p>';
    if (sec === "language") return '<h3 class="kh">Language</h3>' + row("Display language", "KRYPTIK is written in English only for now. Other languages have not been translated.", seg("lang", [["en", "English"]], P.lang)) + '<p class="ks" style="margin-top:14px">To read it in another language, use your browser\'s translate feature. Indicators, CVE numbers and code stay as they are.</p>';
    var it = stored(), total = it.reduce(function (s, x) { return s + x[1]; }, 0);
    return '<h3 class="kh">Privacy</h3><p class="ks" style="margin-bottom:12px">KRYPTIK has no server and no account database. Everything below is stored only in this browser. Nothing is sent to us.</p>' +
      '<div class="kstore">' + (it.length ? it.map(function (x) { return '<div class="krow slim"><div class="kt">' + esc(LABEL[x[0]] || x[0]) + '</div><div class="ks">' + (x[1] > 1024 ? Math.round(x[1] / 1024) + " KB" : x[1] + " bytes") + "</div></div>"; }).join("") : '<div class="ks">Nothing is stored yet.</div>') + "</div>" +
      '<div class="kact"><button class="btn" data-act="export" type="button">Download my data</button><button class="btn" data-act="erase" type="button" style="border-color:#ff2e3f;color:#ff6b78">Erase everything on this device</button></div>' +
      '<h4 class="kh2">Your Google account</h4><p class="ks">Two-step verification, passkeys and password are managed by Google, not by KRYPTIK.</p><div class="kact"><a class="btn" target="_blank" rel="noopener noreferrer" href="https://myaccount.google.com/security">Secure my Google account</a><a class="btn" target="_blank" rel="noopener noreferrer" href="https://myaccount.google.com/connections">Remove KRYPTIK\'s access</a></div>' +
      '<h4 class="kh2">Email</h4><p class="ks">To stop emails, use the unsubscribe link at the bottom of any message.</p><p style="margin-top:14px"><a href="privacy.html" target="_blank" rel="noopener">Read the privacy policy</a> · <a href="terms.html" target="_blank" rel="noopener">Terms</a></p>';
  }
  function open(sec, user, h) {
    var cur = sec || "appearance";
    function draw() {
      var m = shell("Settings", '<div class="khead"><h2>Settings</h2><button class="kx" data-x type="button" aria-label="Close">✕</button></div><div class="kbody"><nav class="knav" aria-label="Settings sections">' + SECTIONS.map(function (s) { return '<button type="button" data-sec="' + s[0] + '"' + (s[0] === cur ? ' class="on"' : "") + ">" + s[1] + "</button>"; }).join("") + '</nav><div class="kpane">' + pane(cur, user) + "</div></div>");
      m.addEventListener("click", function (e) {
        var s = e.target.closest("[data-sec]"); if (s) { cur = s.getAttribute("data-sec"); return draw(); }
        var st = e.target.closest("[data-set]"); if (st) { var k = st.getAttribute("data-set"), v = st.getAttribute("data-v"); P[k] = k === "size" ? +v : (k === "dense" ? v === "true" : v); save(); apply(); return draw(); }
        var tg = e.target.closest("[data-toggle]"); if (tg) { var n = tg.getAttribute("data-toggle"); P[n] = !P[n]; if (n === "desktop" && P.desktop && G.Notification && Notification.permission !== "granted") Notification.requestPermission().then(function (r) { if (r !== "granted") { P.desktop = false; save(); draw(); } }); save(); apply(); return draw(); }
        var a = e.target.closest("[data-act]"); if (!a) return; var act = a.getAttribute("data-act");
        if (act === "export") { var o = {}; stored().forEach(function (x) { try { o[x[0]] = JSON.parse(localStorage.getItem(x[0])); } catch (er) { o[x[0]] = localStorage.getItem(x[0]); } }); var url = URL.createObjectURL(new Blob([JSON.stringify(o, null, 2)], { type: "application/json" })), l = document.createElement("a"); l.href = url; l.download = "kryptik-my-data.json"; document.body.appendChild(l); l.click(); l.remove(); setTimeout(function () { URL.revokeObjectURL(url); }, 500); }
        else if (act === "erase") { if (!confirm("Erase everything KRYPTIK saved on this device, including your sign-in, My feed boards, watched domains and these settings? This cannot be undone.")) return; stored().forEach(function (x) { try { localStorage.removeItem(x[0]); } catch (er) { } }); closeModal(); location.hash = "#/overview"; location.reload(); }
      });
    }
    draw();
  }
  function notify(title, body) {
    if (!P.desktop || !G.Notification || Notification.permission !== "granted" || !document.hidden) return;
    try { new Notification(title, { body: body, tag: "kryptik-live", icon: "img/k-192.png" }); } catch (e) { }
  }
  G.Settings = { mount: mount, open: open, prefs: function () { return P; }, notify: notify, help: help, apply: apply };
})();
