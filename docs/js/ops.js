/* KRYPTIK dark mode: the OSINT toolkit lives in its own world.
   Entering it swaps the theme, the sidebar and the background. Leaving it brings the normal site back. */
(function () {
  "use strict";
  var G = window, rs = null, on = false, timer = 0, cv = null, ac = "#ff2e3f", tick = 0;
  var CH = "01アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホ0123456789ABCDEF<>/{}#$%".split("");

  function calm() { return document.body.classList.contains("calm") || (G.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches); }
  var HC = ["#00ff9c", "#00e5ff", "#ff2e3f", "#ffffff", "#ffd400", "#b388ff"], GL = "01アイウエオカキクケコサシスセソ#$%&@<>/{}[]=+*0123456789ABCDEF".split("");
  function rc() { return HC[(Math.random() * HC.length) | 0]; }
  function rg() { return GL[(Math.random() * GL.length) | 0]; }
  /* Each line is typed one letter at a time. A letter first flickers through random symbols in random colours,
     then locks onto the real one. When leaving, the same happens backwards: letters scramble and fall away. */
  function fx(lines, ms, leaving) {
    if (calm()) return false;
    var d = document.createElement("div"); d.id = "darkfx"; d.setAttribute("aria-hidden", "true"); d.innerHTML = '<div class="dfx-in"></div><div class="dfx-glitch"></div>'; document.body.appendChild(d);
    var box = d.querySelector(".dfx-in"), per = ms / (lines.length + 1), li = 0, timers = [];
    function line(txt) {
      var row = document.createElement("div"); box.appendChild(row);
      var sp = txt.split("").map(function (c) { var e = document.createElement("span"); e.textContent = leaving ? c : " "; e.className = "dfx-c"; row.appendChild(e); return e; });
      var step = Math.max(14, Math.min(46, (per * 0.8) / Math.max(1, txt.length))), n = 0;
      var t = setInterval(function () {
        n++;
        sp.forEach(function (e, i) {
          var c = txt.charAt(i), at = leaving ? n - i : i - n;
          if (c === " ") { e.textContent = " "; return; }
          if (!leaving) {
            if (i < n - 3) { e.textContent = c; e.style.color = ""; e.className = "dfx-c ok"; }
            else if (i <= n) { e.textContent = rg(); e.style.color = rc(); }
          } else {
            if (at < 0) { e.textContent = c; }
            else if (at < 4) { e.textContent = rg(); e.style.color = rc(); e.className = "dfx-c"; }
            else { e.textContent = ""; }
          }
        });
        if (n > txt.length + 5) clearInterval(t);
      }, step);
      timers.push(t);
    }
    (function next() { if (li < lines.length) { line(lines[li++]); timers.push(setTimeout(next, per)); } })();
    setTimeout(function () { timers.forEach(clearInterval); d.classList.add("out"); setTimeout(function () { d.remove(); }, 450); }, ms);
    return true;
  }
  function startRain() {
    if (cv || calm()) return;
    cv = document.createElement("canvas"); cv.id = "rain"; cv.setAttribute("aria-hidden", "true"); document.body.insertBefore(cv, document.body.firstChild);
    var g = cv.getContext("2d"), W = 0, H = 0, cols = [], fs = 15;
    function fit() { W = cv.width = innerWidth; H = cv.height = innerHeight; cols = []; for (var i = 0; i < Math.ceil(W / fs); i++) cols.push(Math.random() * H / fs); g.fillStyle = "#030203"; g.fillRect(0, 0, W, H); }
    fit(); rs = fit; addEventListener("resize", rs);
    timer = setInterval(function () {
      if (document.hidden) return;
      if (tick++ % 20 === 0) ac = getComputedStyle(document.documentElement).getPropertyValue("--y").trim() || "#ff2e3f";
      g.fillStyle = "rgba(3,2,3,.14)"; g.fillRect(0, 0, W, H); g.font = fs + "px ui-monospace,Menlo,monospace";
      for (var i = 0; i < cols.length; i++) {
        var y = cols[i] * fs; g.fillStyle = Math.random() < .04 ? "#ffffff" : ac; g.fillText(CH[(Math.random() * CH.length) | 0], i * fs, y);
        cols[i] = y > H && Math.random() > .975 ? 0 : cols[i] + 1;
      }
    }, 75);
  }
  function stopRain() { if (rs) { removeEventListener("resize", rs); rs = null; } clearInterval(timer); timer = 0; if (cv) { cv.remove(); cv = null; } }

  function cap(s) { s = String(s); return s.charAt(0).toUpperCase() + s.slice(1); }
  var GI = { domains: "◍", network: "⇅", brand: "◈", people: "✉", breach: "⚑", files: "⌘", research: "⚗", search: "⌕" };
  function buildNav() {
    var O = G.Osint, host = document.getElementById("nav3"); if (!O || !host || host.getAttribute("data-built")) return;
    var order = ["network", "domains", "people", "files", "breach", "brand", "research", "search"], html = "";
    order.forEach(function (g) {
      var list = O.tools.filter(function (t) { return t[2] === g && !t[3]; }), nm = cap(O.groupNames[g] || g);
      html += '<details data-g="' + g + '"><summary title="' + nm + '"><i class="gi">' + (GI[g] || "•") + '</i><span class="gl">' + nm + "</span></summary>";
      list.forEach(function (t) { html += '<a href="#/osint/' + t[0] + '" data-tool="' + t[0] + '">' + t[1] + "</a>"; });
      html += "</details>";
    });
    host.innerHTML = html; host.setAttribute("data-built", "1");
    // In the collapsed sidebar a group icon goes straight to that group's first tool.
    host.addEventListener("click", function (e) {
      if (!document.body.classList.contains("mini")) return;
      var s = e.target.closest("summary"); if (!s) return; e.preventDefault();
      var a1 = s.parentElement.querySelector("a"); if (a1) location.hash = a1.getAttribute("href");
    });
  }
  function mark(tool) {
    var gr = G.Osint && Osint.groupOf(tool);
    [].forEach.call(document.querySelectorAll("#nav3 details"), function (d) { var cur = d.getAttribute("data-g") === gr; d.classList.toggle("cur", cur); if (cur) d.open = true; });
    [].forEach.call(document.querySelectorAll("#nav3 [data-tool]"), function (a) { a.classList.toggle("on", a.getAttribute("data-tool") === tool); });
  }

  function sync(want) {
    if (want === on) return;
    on = want; G.__ops = want;
    document.body.classList.toggle("ops", want); document.documentElement.classList.toggle("ops", want);
    if (G.Settings) Settings.apply();
    var lg = document.getElementById("leavedark"); if (lg) lg.hidden = !want;
    if (want) {
      fx(["> entering dark mode", "> loading the OSINT toolkit", "> " + (window.Osint && Osint.tools ? Osint.tools.filter(function (t) { return !t[3]; }).length : 32) + " tools online", "> welcome, operator"], 1500);
      buildNav(); startRain();
    } else {
      fx(["> leaving dark mode", "> clearing the trail", "> back to the surface"], 1200, true);
      stopRain();
    }
  }
  G.Ops = { fx: function (l, ms) { var r = fx(l, ms); return r !== false; }, sync: sync, mark: mark, isOn: function () { return on; } };
})();
