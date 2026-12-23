/* KRYPTIK forecast and risk.
   1. Adversary risk score, 0 to 10, from three visible factors.
   2. A forecast of how many vulnerabilities CISA marks as exploited each month.
   3. Where the news is pointing, by country and industry.
   Everything is computed in the browser from the data already on the page. */
(function () {
  "use strict";
  var G = typeof window !== "undefined" ? window : {}, C = G.Charts || { esc: String, fmt: String }, esc = C.esc, fmt = C.fmt;

  /* ---------- adversary risk ---------- */
  function daysSince(d, now) { var t = Date.parse(d); return isNaN(t) ? 99999 : (now - t) / 864e5; }
  function scoreActor(a, news, kevById, now) {
    var n14 = news.filter(function (n) { return (n.a || []).indexOf(a.id) >= 0 && now - Date.parse(n.d) <= 14 * 864e5; }).length;
    var mod = daysSince(a.modified, now);
    var recent = Math.min(1, n14 / 4) * 2.5 + (mod <= 90 ? 1 : mod <= 365 ? .6 : mod <= 730 ? .3 : 0);
    var nt = (a.techniques || []).length, ns = (a.software || []).length;
    var cap = Math.min(1, Math.log(1 + nt) / Math.log(131)) * 2 + Math.min(1, Math.log(1 + ns) / Math.log(50)) * 1.5;
    var inK = (a.cves || []).filter(function (c) { return kevById[c]; });
    var ran = inK.some(function (c) { return kevById[c].ransom; });
    var ex = Math.min(1, inK.length / 6) * 2 + (ran ? 1 : 0);
    var total = recent + cap + ex;
    return {
      a: a, total: Math.round(total * 10) / 10,
      f: [Math.round(recent * 10) / 10, Math.round(cap * 10) / 10, Math.round(ex * 10) / 10],
      why: [
        n14 + " " + (n14 === 1 ? "story" : "stories") + " in 14 days" + (a.modified ? ", profile updated " + a.modified : ""),
        nt + " techniques and " + ns + " tools on record",
        inK.length ? inK.length + " exploited " + (inK.length === 1 ? "vulnerability" : "vulnerabilities") + " tied to it" + (ran ? ", including ransomware use" : "") : "no exploited vulnerabilities tied to it"
      ]
    };
  }

  /* ---------- forecast (Holt-Winters, additive) ---------- */
  function mean(x) { var s = 0; x.forEach(function (v) { s += v; }); return x.length ? s / x.length : 0; }
  function hwFit(y, m, a, b, g) {
    var L = mean(y.slice(0, m)), T = (mean(y.slice(m, 2 * m)) - L) / m, S = [], res = [], i, sse = 0;
    for (i = 0; i < m; i++) S[i] = y[i] - L;
    for (var t = m; t < y.length; t++) {
      var f = L + T + S[t - m], e = y[t] - f; res.push(e); sse += e * e;
      var L2 = a * (y[t] - S[t - m]) + (1 - a) * (L + T);
      T = b * (L2 - L) + (1 - b) * T;
      S[t] = g * (y[t] - L2) + (1 - g) * S[t - m]; L = L2;
    }
    return { L: L, T: T, S: S, sse: sse, res: res, n: y.length, m: m };
  }
  function hwBest(y, m) {
    var best = null;
    [.1, .2, .3, .5].forEach(function (a) { [0, .02, .05].forEach(function (b) { [.05, .15, .3].forEach(function (g) {
      var r = hwFit(y, m, a, b, g); if (!best || r.sse < best.sse) best = r;
    }); }); });
    return best;
  }
  function hwForecast(fit, h) {
    var sd = Math.sqrt(fit.sse / Math.max(1, fit.res.length)), out = [];
    for (var k = 1; k <= h; k++) {
      var v = Math.max(0, fit.L + k * fit.T * .8 + fit.S[fit.n - fit.m + ((k - 1) % fit.m)]), w = 1.28 * sd * (1 + .12 * (k - 1));
      out.push({ v: v, lo: Math.max(0, v - w), hi: v + w });
    }
    return out;
  }
  function monthKey(d) { return d.slice(0, 7); }
  function series(kev, nowIso) {
    var cnt = {}, cur = monthKey(nowIso), min = "9999";
    kev.forEach(function (k) { if (!k.added) return; var m = monthKey(k.added); cnt[m] = (cnt[m] || 0) + 1; if (m < min) min = m; });
    var keys = [], y = +min.slice(0, 4), mo = +min.slice(5, 7);
    if (min < "2023-01") { min = "2023-01"; y = 2023; mo = 1; }
    for (;;) { var key = y + "-" + (mo < 10 ? "0" : "") + mo; if (key >= cur) break; keys.push(key); mo++; if (mo > 12) { mo = 1; y++; } }
    return { keys: keys, y: keys.map(function (k) { return cnt[k] || 0; }), thisMonth: cnt[cur] || 0, cur: cur };
  }
  function nextKeys(last, h) { var y = +last.slice(0, 4), mo = +last.slice(5, 7), out = []; for (var i = 0; i < h; i++) { mo++; if (mo > 12) { mo = 1; y++; } out.push(y + "-" + (mo < 10 ? "0" : "") + mo); } return out; }
  var MN = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  function lbl(k) { return MN[+k.slice(5, 7) - 1] + " " + k.slice(2, 4); }

  function backtest(y) {
    var h = 6; if (y.length < 36) return null;
    var tr = y.slice(0, y.length - h), te = y.slice(y.length - h), f = hwForecast(hwBest(tr, 12), h);
    var base = mean(tr.slice(-12)), eh = 0, en = 0;
    te.forEach(function (v, i) { eh += Math.abs(v - f[i].v); en += Math.abs(v - base); });
    return { model: eh / h, naive: en / h };
  }

  function chart(sr, fc, hist) {
    var W = 880, H = 300, pl = 44, pr = 12, pt = 14, pb = 34;
    var yh = sr.y.slice(-hist), kh = sr.keys.slice(-hist), kf = nextKeys(sr.keys[sr.keys.length - 1], fc.length);
    var n = yh.length + fc.length, mx = Math.max.apply(null, yh.concat(fc.map(function (f) { return f.hi; }))) * 1.08 || 1;
    function X(i) { return pl + i * (W - pl - pr) / (n - 1); }
    function Y(v) { return H - pb - v / mx * (H - pt - pb); }
    var s = '<svg viewBox="0 0 ' + W + " " + H + '" role="img" aria-label="Monthly exploited vulnerabilities and forecast" style="width:100%;height:auto">';
    for (var g = 0; g <= 4; g++) { var gv = mx * g / 4; s += '<line x1="' + pl + '" x2="' + (W - pr) + '" y1="' + Y(gv) + '" y2="' + Y(gv) + '" stroke="rgba(255,90,100,.14)"/><text x="' + (pl - 8) + '" y="' + (Y(gv) + 4) + '" text-anchor="end" fill="#8f8087" font-size="11">' + Math.round(gv) + "</text>"; }
    var band = fc.map(function (f, i) { return X(yh.length + i) + "," + Y(f.hi); }).concat(fc.slice().reverse().map(function (f, i) { return X(yh.length + fc.length - 1 - i) + "," + Y(f.lo); }));
    s += '<polygon points="' + X(yh.length - 1) + "," + Y(yh[yh.length - 1]) + " " + band.join(" ") + '" fill="rgba(255,46,63,.16)"/>';
    s += '<polyline fill="none" stroke="#f3e9ec" stroke-width="2" points="' + yh.map(function (v, i) { return X(i) + "," + Y(v); }).join(" ") + '"/>';
    s += '<polyline fill="none" stroke="#ff2e3f" stroke-width="2.4" stroke-dasharray="6 5" points="' + X(yh.length - 1) + "," + Y(yh[yh.length - 1]) + " " + fc.map(function (f, i) { return X(yh.length + i) + "," + Y(f.v); }).join(" ") + '"/>';
    yh.forEach(function (v, i) { s += '<circle cx="' + X(i) + '" cy="' + Y(v) + '" r="7" fill="transparent"><title>' + lbl(kh[i]) + ": " + v + "</title></circle>"; });
    fc.forEach(function (f, i) { s += '<circle cx="' + X(yh.length + i) + '" cy="' + Y(f.v) + '" r="3.5" fill="#ff2e3f"><title>' + lbl(kf[i]) + " forecast: " + Math.round(f.v) + " (" + Math.round(f.lo) + " to " + Math.round(f.hi) + ")</title></circle>"; });
    kh.concat(kf).forEach(function (k, i) { if (i % 4 === 0 && n - 1 - i > 1 || i === n - 1) s += '<text x="' + X(i) + '" y="' + (H - 10) + '" text-anchor="middle" fill="#8f8087" font-size="11">' + lbl(k) + "</text>"; });
    return s + "</svg>";
  }

  /* ---------- page ---------- */
  function render(ctx) {
    var D = ctx.D, news = (D.news && D.news.items) || [], now = Date.parse((D.summary && D.summary.generated) || new Date().toISOString());
    var kevById = {}; D.kev.forEach(function (k) { kevById[k.id] = k; });
    var scored = D.actors.map(function (a) { return scoreActor(a, news, kevById, now); }).sort(function (x, y) { return y.total - x.total; });
    var sr = series(D.kev, new Date(now).toISOString()), st = { h: 6 };
    var bt = backtest(sr.y), fit = sr.y.length >= 30 ? hwBest(sr.y, 12) : null;

    function forecastCard() {
      if (!fit) return '<div class="card"><div class="empty">Not enough history to forecast yet.</div></div>';
      var fc = hwForecast(fit, st.h), nk = nextKeys(sr.keys[sr.keys.length - 1], st.h), nm = fc[0];
      var sel = '<span class="tags">' + [3, 6, 12].map(function (h) { return '<button class="pill' + (st.h === h ? " on" : "") + '" data-h="' + h + '" type="button">' + h + " months</button>"; }).join("") + "</span>";
      return '<div class="card"><header><h2>Exploited vulnerabilities per month</h2>' + sel + "</header>" +
        '<div class="det" style="margin-bottom:10px"><div class="big">' + Math.round(nm.v) + '<small> expected in ' + esc(lbl(nk[0])) + '</small></div><div class="muted" style="flex:1;min-width:240px">Likely range ' + Math.round(nm.lo) + " to " + Math.round(nm.hi) + ". " + sr.thisMonth + " added so far this month" + (sr.thisMonth > nm.hi ? ", already above that range, so CISA is adding more than usual. " : ". ") + "The white line is what CISA added each month, the red dashed line is the forecast and the shaded area is the likely range (80 percent).</div></div>" +
        chart(sr, fc, 36) +
        '<p class="muted" style="margin-top:8px">' + (bt ? "Checked against the last 6 months it had not seen, the forecast missed by " + bt.model.toFixed(1) + " a month on average, against " + bt.naive.toFixed(1) + " for simply repeating the last year's average. " + (bt.model < bt.naive ? "So it beats the simple guess." : "So it does not beat the simple guess, treat it as a rough guide.") : "") + " This forecasts CISA's exploited list, not attacker activity in general. KRYPTIK holds a few weeks of news, which is too little to forecast actors.</p></div>";
    }

    function riskCard() {
      var top = scored.slice(0, 15), max = 10;
      var cols = ["#ff7a3d", "#6aa2ff", "#ff2e3f"], names = ["Recent activity", "Capability", "Exploitation"];
      var legend = '<div class="tags" style="margin-bottom:12px">' + names.map(function (n, i) { return '<span class="pill"><i style="display:inline-block;width:9px;height:9px;background:' + cols[i] + ';margin-right:6px"></i>' + n + "</span>"; }).join("") + "</div>";
      return '<div class="card mt"><header><h2>Adversary risk</h2><span class="muted">score out of 10 from three factors</span></header>' + legend +
        top.map(function (s, r) {
          var bar = s.f.map(function (v, i) { return '<span title="' + names[i] + " " + v + " of " + [3.5, 3.5, 3][i] + '" style="display:inline-block;height:100%;width:' + (v / max * 100) + "%;background:" + cols[i] + '"></span>'; }).join("");
          return '<a class="rule" href="#/actors/' + esc(s.a.id) + '" style="text-decoration:none;color:inherit"><span class="mono" style="width:26px;color:var(--mute)">' + (r + 1) + "</span><b style=\"min-width:150px\">" + esc(s.a.name) + '</b><span style="flex:1;min-width:160px;height:12px;background:rgba(255,255,255,.06);display:flex">' + bar + '</span><b style="width:44px;text-align:right">' + s.total.toFixed(1) + '</b><span class="muted" style="flex:1 1 100%;order:9;font-weight:400;font-size:13px;margin-left:26px">' + esc(s.a.origin || "Unknown origin") + ". " + esc(s.why.join(". ")) + ".</span></a>";
        }).join("") +
        '<p class="muted" style="margin-top:10px">Recent activity (up to 3.5): stories in the last 14 days and how recently MITRE updated the profile. Capability (up to 3.5): techniques and tools on record. Exploitation (up to 3): exploited vulnerabilities linked to the group, with extra weight for ransomware use. It ranks groups by what is publicly known, it does not predict who will attack you.</p></div>';
    }

    function geoCard() {
      function tally(key) { var c = {}; news.forEach(function (n) { (n[key] || []).forEach(function (x) { c[x] = (c[x] || 0) + 1; }); }); return Object.keys(c).map(function (k) { return [k, c[k]]; }).sort(function (a, b) { return b[1] - a[1]; }).slice(0, 10); }
      function bars(list) { var m = list.length ? list[0][1] : 1; return list.map(function (r) { return '<a class="rule" style="text-decoration:none;color:inherit" href="#/lookup/' + encodeURIComponent(r[0]) + '"><b style="min-width:170px">' + esc(r[0]) + '</b><span style="flex:1;height:10px;background:rgba(255,255,255,.06)"><span style="display:block;height:100%;width:' + (r[1] / m * 100) + '%;background:#ff2e3f"></span></span><span class="muted" style="width:36px;text-align:right">' + r[1] + "</span></a>"; }).join(""); }
      return '<div class="grid g2 mt"><div class="card"><header><h2>Countries in the news</h2><span class="muted">stories in the last two weeks</span></header>' + bars(tally("co")) + '</div><div class="card"><header><h2>Industries in the news</h2><span class="muted">stories in the last two weeks</span></header>' + bars(tally("in")) + '</div></div><p class="muted mt">Counts come from country and industry words in story titles and summaries. They show what is being reported, not where attackers will strike next.</p>';
    }

    function draw() { ctx.view.innerHTML = '<div class="ph"><h1>Forecast and risk</h1><p>Which threat groups carry the most risk right now, and how many exploited vulnerabilities to expect next.</p></div>' + '<div id="fc">' + forecastCard() + "</div>" + riskCard() + geoCard(); }
    draw();
    ctx.view.onclick = function (e) { var b = e.target.closest("[data-h]"); if (b) { st.h = +b.getAttribute("data-h"); document.getElementById("fc").innerHTML = forecastCard(); } };
  }
  G.Risk = { render: render, scoreActor: scoreActor, hwBest: hwBest, hwForecast: hwForecast, series: series };
  if (typeof module !== "undefined") module.exports = G.Risk;
})();
