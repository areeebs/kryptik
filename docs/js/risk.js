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
  /* A second, simpler model: simple smoothing plus half the long run slope (the "Theta" idea). It ignores seasons, so it balances Holt-Winters. */
  function thetaFc(y, h) {
    var n = y.length, best = null, i;
    [.1, .2, .3, .5, .7].forEach(function (al) { var l = y[0], sse = 0; for (i = 1; i < n; i++) { var e = y[i] - l; sse += e * e; l += al * e; } if (!best || sse < best.sse) best = { al: al, l: l, sse: sse }; });
    var mx = (n - 1) / 2, my = mean(y), nu = 0, de = 0; for (i = 0; i < n; i++) { nu += (i - mx) * (y[i] - my); de += (i - mx) * (i - mx); }
    var slope = de ? nu / de : 0, out = []; for (var k = 1; k <= h; k++) out.push(Math.max(0, best.l + .5 * slope * (k + 1 / best.al - 1)));
    return out;
  }
  function comboFc(y, h, fit) {
    var hw = hwForecast(fit, h), th = thetaFc(y, h);
    return hw.map(function (f, i) { var v = (f.v + th[i]) / 2, gap = Math.abs(f.v - th[i]) / 2; return { v: v, lo: Math.max(0, v - (f.v - f.lo) - gap), hi: v + (f.hi - f.v) + gap }; });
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
    var tr = y.slice(0, y.length - h), te = y.slice(y.length - h), fit = hwBest(tr, 12), hw = hwForecast(fit, h), cb = comboFc(tr, h, fit), th = thetaFc(tr, h);
    var base = mean(tr.slice(-12)), e = { hw: 0, theta: 0, combo: 0, naive: 0 };
    te.forEach(function (v, i) { e.hw += Math.abs(v - hw[i].v); e.theta += Math.abs(v - th[i]); e.combo += Math.abs(v - cb[i].v); e.naive += Math.abs(v - base); });
    return { hw: e.hw / h, theta: e.theta / h, combo: e.combo / h, naive: e.naive / h, model: Math.min(e.hw, e.combo) / h, useCombo: e.combo < e.hw };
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
    var pts = []; yh.forEach(function (v, i) { pts.push({ k: kh[i], v: v, x: X(i) / W, f: false }); }); fc.forEach(function (f, i) { pts.push({ k: kf[i], v: f.v, lo: f.lo, hi: f.hi, x: X(yh.length + i) / W, f: true }); });
    chart.pts = pts; var bw = (W - pl - pr) / (n - 1);
    s += '<line id="fc-line" x1="0" x2="0" y1="' + pt + '" y2="' + (H - pb) + '" stroke="#fff" stroke-opacity=".5" stroke-dasharray="3 3" visibility="hidden" pointer-events="none"/>';
    pts.forEach(function (p, i) { s += '<rect data-mi="' + i + '" x="' + (X(i) - bw / 2) + '" y="0" width="' + bw + '" height="' + H + '" fill="transparent" style="cursor:pointer"/>'; });
    return s + "</svg>";
  }

  /* ---------- page ---------- */
  function render(ctx) {
    var D = ctx.D, news = (D.news && D.news.items) || [], now = Date.parse((D.summary && D.summary.generated) || new Date().toISOString());
    var kevById = {}; D.kev.forEach(function (k) { kevById[k.id] = k; });
    var scored = D.actors.map(function (a) { return scoreActor(a, news, kevById, now); }).sort(function (x, y) { return y.total - x.total; });
    var sr = series(D.kev, new Date(now).toISOString()), st = { h: 6 };
    var bt = backtest(sr.y), fit = sr.y.length >= 30 ? hwBest(sr.y, 12) : null;

    function monthDetail() {
      var p = st.sel != null && chart.pts ? chart.pts[st.sel] : null;
      if (!p) return '<p class="muted" style="margin-top:8px">Hover over the chart to read any month. Click a month to see what CISA added then.</p>';
      if (p.f) return '<div class="rule" style="margin-top:10px"><b>' + esc(lbl(p.k)) + ' forecast</b><span class="muted">about ' + Math.round(p.v) + " expected, likely range " + Math.round(p.lo) + " to " + Math.round(p.hi) + ". These have not happened yet.</span></div>";
      var rows = D.kev.filter(function (k) { return k.added && k.added.slice(0, 7) === p.k; }).sort(function (a, b) { return b.prio - a.prio; }), vend = {};
      rows.forEach(function (k) { vend[k.vendor] = (vend[k.vendor] || 0) + 1; });
      var tv = Object.keys(vend).sort(function (a, b) { return vend[b] - vend[a]; }).slice(0, 6), ran = rows.filter(function (k) { return k.ransom; }).length;
      return '<div class="card" style="margin-top:12px;background:rgba(255,46,63,.05)"><header><h2>' + esc(lbl(p.k)) + ": " + rows.length + ' added</h2><span class="muted">' + ran + " tied to ransomware</span></header>" +
        (tv.length ? '<div class="tags" style="margin-bottom:10px">' + tv.map(function (v) { return '<span class="pill">' + esc(v) + " " + vend[v] + "</span>"; }).join("") + "</div>" : "") +
        rows.slice(0, 8).map(function (k) { return '<div class="rule"><b><a href="#/vulns/' + esc(k.id) + '">' + esc(k.id) + "</a> " + esc(k.name || k.product) + '</b><span class="muted">' + esc(k.vendor) + ", priority " + k.prio + "</span></div>"; }).join("") + (rows.length > 8 ? '<p class="muted">Showing the 8 highest priority. <a href="#/vulns">Open all vulnerabilities</a></p>' : "") + "</div>";
    }
    function forecastCard() {
      if (!fit) return '<div class="card"><div class="empty">Not enough history to forecast yet.</div></div>';
      var fc = (bt && bt.useCombo) ? comboFc(sr.y, st.h, fit) : hwForecast(fit, st.h), nk = nextKeys(sr.keys[sr.keys.length - 1], st.h), nm = fc[0];
      var sel = '<span class="tags">' + [3, 6, 12].map(function (h) { return '<button class="pill' + (st.h === h ? " on" : "") + '" data-h="' + h + '" type="button">' + h + " months</button>"; }).join("") + "</span>";
      return '<div class="card"><header><h2>Exploited vulnerabilities per month</h2>' + sel + "</header>" +
        '<div class="det" style="margin-bottom:10px"><div class="big">' + Math.round(nm.v) + '<small> expected in ' + esc(lbl(nk[0])) + '</small></div><div class="muted" style="flex:1;min-width:240px">Likely range ' + Math.round(nm.lo) + " to " + Math.round(nm.hi) + ". " + sr.thisMonth + " added so far this month" + (sr.thisMonth > nm.hi ? ", already above that range, so CISA is adding more than usual. " : ". ") + "The white line is what CISA added each month, the red dashed line is the forecast and the shaded area is the likely range (80 percent).</div></div>" +
        '<div id="fc-wrap" style="position:relative">' + chart(sr, fc, 36) + '<div id="fc-tip" hidden></div></div><div id="fc-detail">' + monthDetail() + "</div>" +
        '<p class="muted" style="margin-top:8px">' + (bt ? "Checked against the last 6 months it had not seen, " + (bt.useCombo ? "the forecast (an average of Holt-Winters and a simpler trend model) " : "the forecast (Holt-Winters) ") + "missed by " + bt.model.toFixed(1) + " a month on average. For comparison: Holt-Winters alone " + bt.hw.toFixed(1) + ", the simpler model alone " + bt.theta.toFixed(1) + ", and simply repeating the last year's average " + bt.naive.toFixed(1) + ". " + (bt.model < bt.naive ? "So it beats the simple guess." : "So it does not beat the simple guess, treat it as a rough guide.") : "") + " This forecasts CISA's exploited list, not attacker activity in general. KRYPTIK holds a few weeks of news, which is too little to forecast actors.</p></div>";
    }

    st.rq = ""; st.ro = ""; st.ri = ""; st.rn = 15;
    var RC = ["#ff7a3d", "#6aa2ff", "#ff2e3f"], RN = ["Recent activity", "Capability", "Exploitation"];
    function riskRows() {
      var q = st.rq.toLowerCase().trim();
      var l = scored.filter(function (s) { var a = s.a; return (!q || (a.name + " " + (a.aliases || []).join(" ")).toLowerCase().indexOf(q) >= 0) && (!st.ro || a.origin === st.ro) && (!st.ri || (a.industries || []).some(function (x) { return x[0] === st.ri; })); });
      var show = l.slice(0, st.rn);
      return '<p class="muted" style="margin:0 0 8px">' + l.length + " of " + scored.length + " groups</p>" + (show.length ? '<div class="grid g3">' + show.map(function (s, i) {
        var bar = s.f.map(function (v, k) { return '<span title="' + RN[k] + " " + v + " of " + [3.5, 3.5, 3][k] + '" style="display:inline-block;height:100%;width:' + (v / 10 * 100) + "%;background:" + RC[k] + '"></span>'; }).join("");
        return '<a class="actor" href="#/actors/' + esc(s.a.id) + '" data-from="risk"><h3>' + (i + 1) + ". " + esc(s.a.name) + '</h3><div class="al">' + esc(s.a.origin || "Unknown origin") + '</div><div style="display:flex;align-items:center;gap:10px"><span style="flex:1;height:12px;background:rgba(255,255,255,.06);display:flex">' + bar + '</span><b style="font-size:20px">' + s.total.toFixed(1) + "</b></div><p>" + esc(s.why.join(". ")) + ".</p></a>";
      }).join("") + "</div>" : '<div class="empty">No group matches those filters.</div>') + (l.length > st.rn ? '<button class="btn" data-more type="button" style="margin-top:10px">Show 15 more</button>' : "");
    }
    function riskCard() {
      var origins = {}, inds = {}; scored.forEach(function (s) { if (s.a.origin) origins[s.a.origin] = 1; (s.a.industries || []).forEach(function (x) { inds[x[0]] = (inds[x[0]] || 0) + 1; }); });
      var il = Object.keys(inds).sort(function (a, b) { return inds[b] - inds[a]; }).slice(0, 30);
      var legend = '<div class="tags" style="margin-bottom:12px">' + RN.map(function (n, i) { return '<span class="pill"><i style="display:inline-block;width:9px;height:9px;background:' + RC[i] + ';margin-right:6px"></i>' + n + "</span>"; }).join("") + "</div>";
      return '<div class="card mt"><header><h2>Adversary risk</h2><span class="muted">score out of 10 from three factors</span></header>' + legend +
        '<div class="filters" style="margin-bottom:12px"><input id="rk-q" placeholder="Search a group or alias" style="flex:1;min-width:180px"><select id="rk-o"><option value="">Any country of origin</option>' + Object.keys(origins).sort().map(function (o) { return "<option>" + esc(o) + "</option>"; }).join("") + '</select><select id="rk-i"><option value="">Any industry targeted</option>' + il.map(function (o) { return "<option>" + esc(o) + "</option>"; }).join("") + '</select></div><div id="rk-list">' + riskRows() + "</div>" +
        '<p class="muted" style="margin-top:10px">Recent activity (up to 3.5): stories in the last 14 days and how recently MITRE updated the profile. Capability (up to 3.5): techniques and tools on record. Exploitation (up to 3): exploited vulnerabilities linked to the group, with extra weight for ransomware use. It ranks groups by what is publicly known, it does not predict who will attack you.</p></div>';
    }

    var NEWS_CO = {}, NEWS_IN = {};
    news.forEach(function (n) { (n.co || []).forEach(function (x) { NEWS_CO[x] = (NEWS_CO[x] || 0) + 1; }); (n["in"] || []).forEach(function (x) { NEWS_IN[x] = (NEWS_IN[x] || 0) + 1; }); });
    function top(o, k) { return Object.keys(o).sort(function (x, y) { return o[y] - o[x]; }).slice(0, k); }
    var COS = top(NEWS_CO, 8), INS = top(NEWS_IN, 8);
    st.co = ""; st["in"] = "";

    /* Threat pressure: one number for how hot things are right now */
    function pressure() {
      var comps = [], last30 = D.kev.filter(function (k) { return k.days != null && k.days <= 30; }).length, avg = mean(sr.y.slice(-12)) || 1;
      comps.push(["Exploitation tempo", Math.min(100, 50 * last30 / avg), last30 + " added in 30 days, against " + Math.round(avg) + " a month on average"]);
      var rec = D.kev.filter(function (k) { return k.days != null && k.days <= 90; }), rs = rec.filter(function (k) { return k.ransom; }).length;
      comps.push(["Ransomware link", Math.min(100, rs / Math.max(1, rec.length) * 400), rs + " of " + rec.length + " recent additions tied to ransomware"]);
      var n24 = news.filter(function (n) { return now - Date.parse(n.d) < 864e5; }).length, per = news.length / 14;
      comps.push(["News heat", Math.min(100, 50 * n24 / Math.max(1, per)), n24 + " stories today, against " + per.toFixed(0) + " a day on average"]);
      var tot = Math.round(mean(comps.map(function (c) { return c[1]; })));
      var lab = tot < 25 ? "Calm" : tot < 45 ? "Low" : tot < 65 ? "Elevated" : tot < 80 ? "High" : "Severe";
      return { tot: tot, lab: lab, comps: comps };
    }
    function gauge(p) {
      var cx = 150, cy = 140, rr = 112, bands = [[0, 25, "#3f8cff"], [25, 45, "#6aa2ff"], [45, 65, "#f2b230"], [65, 80, "#ff7a3d"], [80, 100, "#ff2e3f"]];
      function pt(v, rad) { var a = Math.PI - Math.PI * v / 100; return [cx + rad * Math.cos(a), cy - rad * Math.sin(a)]; }
      var s = '<svg viewBox="0 0 300 170" style="width:100%;max-width:340px" role="img" aria-label="Threat pressure ' + p.tot + ' out of 100, ' + p.lab + '">';
      bands.forEach(function (b) { var s1 = pt(b[0], rr), s2 = pt(b[1], rr); s += '<path d="M' + s1[0] + " " + s1[1] + " A" + rr + " " + rr + " 0 0 1 " + s2[0] + " " + s2[1] + '" stroke="' + b[2] + '" stroke-width="16" fill="none" opacity=".9"/>'; });
      var nd = pt(p.tot, rr - 22); s += '<line x1="' + cx + '" y1="' + cy + '" x2="' + nd[0] + '" y2="' + nd[1] + '" stroke="#f3e9ec" stroke-width="3" stroke-linecap="round"/><circle cx="' + cx + '" cy="' + cy + '" r="7" fill="#f3e9ec"/>';
      return s + '<text x="' + cx + '" y="' + (cy - 38) + '" text-anchor="middle" fill="#fff" font-size="44" font-weight="800">' + p.tot + "</text></svg>";
    }
    function pressureCard() {
      var kev = D.kev.filter(function (k) { return k.days != null; }), a7 = kev.filter(function (k) { return k.days <= 7; }).length, a30 = kev.filter(function (k) { return k.days <= 30; }), y = kev.filter(function (k) { return k.days <= 365; }).length / 12;
      var rs = a30.filter(function (k) { return k.ransom; }).length, hot = a30.slice().sort(function (p, q) { return (q.epss || 0) - (p.epss || 0); })[0], adv = news.filter(function (n) { return n.s === "cisa" && now - Date.parse(n.d) < 7 * 864e5; }).length;
      function tile(v, l, sub) { return '<div style="border:1px solid var(--line2);padding:12px 14px;background:rgba(16,7,11,.7)"><div style="font:800 30px var(--disp)">' + v + '</div><div><b>' + l + '</b></div><div class="muted" style="font-size:13px;margin-top:3px">' + sub + "</div></div>"; }
      return '<div class="card"><header><h2>Verified signals today</h2><span class="muted">straight from CISA and FIRST, no KRYPTIK score</span></header><div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin-top:6px">' +
        tile(a7, "exploited flaws added in 7 days", "CISA Known Exploited Vulnerabilities. The 12 month average is " + y.toFixed(1) + " a month.") +
        tile(a30.length, "added in 30 days", rs + " of them have known ransomware use, as CISA records it.") +
        tile(hot ? esc(hot.id) : "none", "most likely to be exploited next", hot ? "FIRST EPSS probability " + Math.round((hot.epss || 0) * 1000) / 10 + " percent, " + esc(hot.vendor + " " + hot.product) : "No recent additions") +
        tile(adv, "CISA advisories in 7 days", "Published by CISA and read from its own feed.") + '</div><p class="muted" style="margin:10px 0 0;font-size:13px">Sources: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer">CISA KEV catalog</a> and <a href="https://www.first.org/epss" target="_blank" rel="noopener noreferrer">FIRST EPSS</a>. Updated every hour.</p></div>';
    }

    /* Adversary map: groups sorted into four boxes by how active and how capable they are. Names stay readable. */
    function constellationCard() {
      var all = scored.filter(function (q) { return q.total >= 1; }), HI = 1.75, AC = 1.0;
      var boxes = [
        ["Watch first", "In the news or recently updated, and highly capable", function (q) { return q.f[0] >= AC && q.f[1] >= HI; }, "#ff2e3f"],
        ["Active now", "In the news or recently updated, smaller known toolkit", function (q) { return q.f[0] >= AC && q.f[1] < HI; }, "#ff8a5c"],
        ["Capable, quiet", "Large toolkit, nothing new in the last 90 days", function (q) { return q.f[0] < AC && q.f[1] >= HI; }, "#3f8cff"],
        ["Background", "Smaller toolkit and nothing new lately", function (q) { return q.f[0] < AC && q.f[1] < HI; }, "#8f8087"]
      ];
      return '<div class="card mt"><header><h2>Adversary map</h2><span class="muted">' + all.length + ' groups sorted by recent activity and capability</span></header><div class="advmap">' + boxes.map(function (b) {
        var l = all.filter(b[2]), shown = l.slice(0, b[0] === "Background" ? 12 : 18);
        return '<section class="advbox" style="--c:' + b[3] + '"><h3>' + b[0] + ' <em>' + l.length + '</em></h3><p class="muted">' + b[1] + '</p><div class="tags">' + (shown.length ? shown.map(function (q) { return '<a class="pill advp" href="#/actors/' + esc(q.a.id) + '" title="Risk ' + q.total.toFixed(1) + ' out of 10, activity ' + q.f[0].toFixed(1) + ', capability ' + q.f[1].toFixed(1) + '">' + esc(q.a.name) + ' <b>' + q.total.toFixed(1) + '</b></a>'; }).join("") : '<span class="muted">None right now.</span>') + (l.length > shown.length ? '<span class="muted">+' + (l.length - shown.length) + ' more in the list below</span>' : '') + '</div></section>';
      }).join("") + '</div><p class="muted" style="margin-top:10px">The number on each group is its risk score out of 10. Activity counts stories in the last 14 days and whether MITRE updated the profile in the last 90 days. Capability counts techniques and tools on record. Hover a name for the detail.</p></div>';
    }

    /* Where it is hitting: country by industry heatmap, plus a focused view */
    function heatCard() {
      function bars(o, list, key) {
        var m = o[list[0]] || 1;
        return list.map(function (x) {
          var on = st[key] === x;
          return '<button type="button" class="pk' + (on ? " on" : "") + '" data-pick="' + key + '" data-v="' + esc(x) + '"><span>' + esc(x) + '</span><i><b style="width:' + (o[x] / m * 100) + '%"></b></i><em>' + o[x] + "</em></button>";
        }).join("");
      }
      return '<div class="card mt"><header><h2>Where it is hitting</h2><span class="muted">stories in the last two weeks</span></header><div class="grid g2"><div class="pkbox"><h4 style="margin-bottom:6px">Countries</h4>' + bars(NEWS_CO, top(NEWS_CO, 10), "co") + '</div><div class="pkbox"><h4 style="margin-bottom:6px">Industries</h4>' + bars(NEWS_IN, top(NEWS_IN, 10), "in") + '</div></div><p class="muted" style="margin-top:8px">Each bar counts the stories that mention that country or industry. Click one, or one of each such as Australia and Healthcare, and the risk for it appears underneath. Click again to clear.</p></div>';
    }
    function focusCard() {
      var co = st.co, ind = st["in"];
      var sel = '<div class="filters"><select id="rk-co"><option value="">Any country</option>' + Object.keys(NEWS_CO).sort().map(function (x) { return "<option" + (co === x ? " selected" : "") + ">" + esc(x) + "</option>"; }).join("") + '</select><select id="rk-in"><option value="">Any industry</option>' + Object.keys(NEWS_IN).sort().map(function (x) { return "<option" + (ind === x ? " selected" : "") + ">" + esc(x) + "</option>"; }).join("") + "</select></div>";
      if (!co && !ind) return '<div class="card mt"><header><h2>Risk by country and industry</h2></header>' + sel + '<p class="muted">Pick a country, an industry, or both, such as Australia and Healthcare. You can also click a square above.</p></div>';
      var m = news.filter(function (s) { return (!co || (s.co || []).indexOf(co) >= 0) && (!ind || (s["in"] || []).indexOf(ind) >= 0); });
      var days = []; for (var d = 13; d >= 0; d--) days.push(0);
      m.forEach(function (s) { var k = Math.floor((now - Date.parse(s.d)) / 864e5); if (k >= 0 && k < 14) days[13 - k]++; });
      var mxd = Math.max.apply(null, days.concat([1])), share = m.length / Math.max(1, news.length), lvl = m.length === 0 ? "No coverage" : share > .2 ? "High" : share > .08 ? "Elevated" : "Low";
      var spark = '<svg viewBox="0 0 280 50" style="width:100%;max-width:300px">' + days.map(function (v, i) { return '<rect x="' + (i * 20 + 2) + '" y="' + (46 - v / mxd * 42) + '" width="16" height="' + Math.max(2, v / mxd * 42) + '" fill="#ff2e3f" opacity=".85"><title>' + v + " stories</title></rect>"; }).join("") + "</svg>";
      var act = {}; m.forEach(function (s) { (s.a || []).forEach(function (x) { act[x] = (act[x] || 0) + 1; }); });
      var seen = Object.keys(act).sort(function (x, y) { return act[y] - act[x]; }).slice(0, 6).map(function (id) { return scored.filter(function (q) { return q.a.id === id; })[0]; }).filter(Boolean);
      var kw = ind ? ind.toLowerCase().split(/ and |,/)[0].split(" ")[0] : "";
      var target = kw ? scored.filter(function (q) { return (q.a.industries || []).some(function (x) { return String(x[0]).toLowerCase().indexOf(kw) >= 0; }); }).slice(0, 6) : [];
      var cves = {}; m.forEach(function (s) { (s.c || []).forEach(function (c) { cves[c] = 1; }); });
      var cl = Object.keys(cves).slice(0, 12);
      function actors(list) { return list.length ? list.map(function (q) { return '<a class="pill" href="#/actors/' + esc(q.a.id) + '">' + esc(q.a.name) + " " + q.total.toFixed(1) + "</a>"; }).join(" ") : '<span class="muted">None on record.</span>'; }
      return '<div class="card mt"><header><h2>Risk for ' + esc([co, ind].filter(Boolean).join(", ")) + '</h2><span class="muted">from two weeks of news and ATT&amp;CK profiles</span></header>' + sel + '<div class="det" style="margin:14px 0"><div class="big">' + m.length + '<small> stories</small></div><div style="flex:1;min-width:240px"><b style="font-size:18px">' + lvl + ' attention</b><div class="muted">' + Math.round(share * 100) + " percent of all stories mention this. Last 14 days:</div>" + spark + "</div></div>" +
        '<h4 style="margin:12px 0 6px">Groups seen in these stories</h4><div class="tags">' + actors(seen) + "</div>" +
        (ind ? '<h4 style="margin:14px 0 6px">Groups whose profiles list ' + esc(ind) + "-like targets</h4><div class=\"tags\">" + actors(target) + "</div>" : "") +
        (cl.length ? '<h4 style="margin:14px 0 6px">Vulnerabilities named in these stories</h4><div class="tags">' + cl.map(function (c) { return '<a class="pill" href="#/vulns/' + esc(c) + '">' + esc(c) + (kevById[c] ? " exploited" : "") + "</a>"; }).join(" ") + "</div>" : "") +
        '<h4 style="margin:14px 0 6px">Stories</h4>' + m.slice(0, 8).map(function (s) { return '<div class="rule"><b><a href="' + esc(window.safeUrl(s.u)) + '" target="_blank" rel="noopener noreferrer">' + esc(s.t) + '</a></b><span class="muted">' + esc(s.d.slice(0, 10)) + "</span></div>"; }).join("") + (m.length ? "" : '<p class="muted">No stories in the last two weeks match both.</p>') + "</div>";
    }

    function draw() {
      ctx.view.innerHTML = '<div class="ph"><h1>Forecast and risk</h1><p>How hot the threat world is today, where it is hitting, what to expect next, and which groups matter.</p><p class="muted" style="font-size:13.5px;max-width:760px">This page is an early warning, not a prediction. The numbers marked CISA and FIRST are published by them. The forecast and the adversary scores are our own reading of that public data, with the method written next to each. They show what is likely, not what will happen.</p></div>' + pressureCard() + '<div id="rk-ransom"></div><div id="rk-heat">' + heatCard() + '</div><div id="rk-focus">' + focusCard() + '</div><div id="fc" class="mt">' + forecastCard() + "</div>" + riskCard() + constellationCard();
    }
    draw();
    if (window.Ransom) Ransom.load().then(function (d) { var el = document.getElementById("rk-ransom"); if (d && el) el.innerHTML = Ransom.card(d, { noMonths: true }); });
    function redrawFocus() { document.getElementById("rk-heat").innerHTML = heatCard(); document.getElementById("rk-focus").innerHTML = focusCard(); }
    ctx.view.onclick = function (e) {
      var b = e.target.closest("[data-h]"); if (b) { st.h = +b.getAttribute("data-h"); st.sel = null; document.getElementById("fc").innerHTML = forecastCard(); return; }
      var fr = e.target.closest("[data-from]"); if (fr) { try { sessionStorage.setItem("kryptik_from", "risk"); } catch (x) { } }
      var m = e.target.closest("[data-mi]"); if (m) { st.sel = +m.getAttribute("data-mi"); document.getElementById("fc-detail").innerHTML = monthDetail(); return; }
      var p = e.target.closest("[data-pick]"); if (p) { var k = p.getAttribute("data-pick") === "co" ? "co" : "in", v = p.getAttribute("data-v"); st[k] = st[k] === v ? "" : v; redrawFocus(); return; }
      if (e.target.closest("[data-more]")) { st.rn += 15; document.getElementById("rk-list").innerHTML = riskRows(); }
    };
    ctx.view.onchange = function (e) {
      var id = e.target.id;
      if (id === "rk-co") { st.co = e.target.value; redrawFocus(); } else if (id === "rk-in") { st["in"] = e.target.value; redrawFocus(); }
      else if (id === "rk-o") { st.ro = e.target.value; st.rn = 15; document.getElementById("rk-list").innerHTML = riskRows(); } else if (id === "rk-i") { st.ri = e.target.value; st.rn = 15; document.getElementById("rk-list").innerHTML = riskRows(); }
    };
    ctx.view.oninput = function (e) { if (e.target.id === "rk-q") { st.rq = e.target.value; st.rn = 15; document.getElementById("rk-list").innerHTML = riskRows(); } };
    ctx.view.onmousemove = function (e) {
      var tip = document.getElementById("fc-tip"); if (!tip) return;
      var r0 = e.target.closest && e.target.closest("[data-mi]"), line = document.getElementById("fc-line");
      if (!r0) { tip.hidden = true; if (line) line.setAttribute("visibility", "hidden"); return; }
      var p = chart.pts[+r0.getAttribute("data-mi")], wrap = document.getElementById("fc-wrap"), x = p.x * wrap.clientWidth;
      tip.innerHTML = "<b>" + esc(lbl(p.k)) + "</b><br>" + (p.f ? Math.round(p.v) + " forecast<br>range " + Math.round(p.lo) + " to " + Math.round(p.hi) : p.v + " added<br>click for details");
      tip.style.left = Math.max(0, Math.min(wrap.clientWidth - 150, x + 12)) + "px"; tip.hidden = false;
      if (line) { line.setAttribute("x1", p.x * 880); line.setAttribute("x2", p.x * 880); line.setAttribute("visibility", "visible"); }
    };
  }
  /* ---------- small versions for My feed ---------- */
  function wdata(D) { var news = (D.news && D.news.items) || [], now = Date.parse((D.summary && D.summary.generated) || new Date().toISOString()), by = {}; D.kev.forEach(function (k) { by[k.id] = k; }); return { news: news, now: now, by: by, sr: series(D.kev, new Date(now).toISOString()) }; }
  function pressureOf(D) {
    var w = wdata(D), last30 = D.kev.filter(function (k) { return k.days != null && k.days <= 30; }).length, avg = mean(w.sr.y.slice(-12)) || 1, rec = D.kev.filter(function (k) { return k.days != null && k.days <= 90; }), rs = rec.filter(function (k) { return k.ransom; }).length;
    var n24 = w.news.filter(function (n) { return w.now - Date.parse(n.d) < 864e5; }).length, per = w.news.length / 14;
    var tot = Math.round(mean([Math.min(100, 50 * last30 / avg), Math.min(100, rs / Math.max(1, rec.length) * 400), Math.min(100, 50 * n24 / Math.max(1, per))]));
    return { tot: tot, lab: tot < 25 ? "Calm" : tot < 45 ? "Low" : tot < 65 ? "Elevated" : tot < 80 ? "High" : "Severe" };
  }
  function gaugeM(p) {
    var cx = 150, cy = 140, rr = 112, bands = [[0, 25, "#3f8cff"], [25, 45, "#6aa2ff"], [45, 65, "#f2b230"], [65, 80, "#ff7a3d"], [80, 100, "#ff2e3f"]];
    function pt(v, rad) { var a = Math.PI - Math.PI * v / 100; return [cx + rad * Math.cos(a), cy - rad * Math.sin(a)]; }
    var s = '<svg viewBox="0 0 300 160" style="width:100%;max-width:300px" role="img" aria-label="Threat pressure ' + p.tot + ' out of 100, ' + p.lab + '">';
    bands.forEach(function (b) { var s1 = pt(b[0], rr), s2 = pt(b[1], rr); s += '<path d="M' + s1[0] + " " + s1[1] + " A" + rr + " " + rr + " 0 0 1 " + s2[0] + " " + s2[1] + '" stroke="' + b[2] + '" stroke-width="16" fill="none" opacity=".92"/>'; });
    var nd = pt(p.tot, rr - 22); return s + '<line x1="' + cx + '" y1="' + cy + '" x2="' + nd[0] + '" y2="' + nd[1] + '" stroke="currentColor" stroke-width="3" stroke-linecap="round"/><circle cx="' + cx + '" cy="' + cy + '" r="7" fill="currentColor"/><text x="' + cx + '" y="' + (cy - 38) + '" text-anchor="middle" fill="currentColor" font-size="44" font-weight="800">' + p.tot + "</text></svg>";
  }
  var WIDGETS = {
    pressure: function (D) { var p = pressureOf(D); return '<div style="text-align:center">' + gaugeM(p) + '<div style="font:800 20px var(--disp);letter-spacing:.12em;text-transform:uppercase">' + p.lab + '</div><p class="muted" style="margin-top:6px"><a href="#/risk">How this is worked out</a></p></div>'; },
    spark: function (D) {
      var w = wdata(D), y = w.sr.y.slice(-24), mx = Math.max.apply(null, y.concat([1])), W = 420, H = 130, pts = y.map(function (v, i) { return [8 + i * (W - 16) / (y.length - 1), H - 12 - v / mx * (H - 28)]; });
      var line = pts.map(function (p) { return p[0] + "," + p[1]; }).join(" "), last = pts[pts.length - 1];
      return '<svg viewBox="0 0 ' + W + " " + H + '" style="width:100%" role="img" aria-label="Exploited vulnerabilities added per month"><defs><linearGradient id="sg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ff2e3f" stop-opacity=".45"/><stop offset="1" stop-color="#ff2e3f" stop-opacity="0"/></linearGradient></defs><polygon points="8,' + (H - 12) + ' ' + line + ' ' + last[0] + ',' + (H - 12) + '" fill="url(#sg)"/><polyline points="' + line + '" fill="none" stroke="#ff2e3f" stroke-width="2.4" stroke-linejoin="round"/><circle cx="' + last[0] + '" cy="' + last[1] + '" r="4" fill="#ff2e3f"/></svg><p class="muted" style="margin-top:4px">Added per month over two years. The last full month had ' + y[y.length - 1] + ", and " + w.sr.thisMonth + ' so far this month. <a href="#/risk">Open the forecast</a></p>';
    },
    topactors: function (D, n) {
      var w = wdata(D), list = D.actors.map(function (a) { return scoreActor(a, w.news, w.by, w.now); }).sort(function (a, b) { return b.total - a.total; }).slice(0, n || 6);
      return list.map(function (s, i) { return '<a class="rule" href="#/actors/' + esc(s.a.id) + '" style="text-decoration:none;color:inherit"><span class="mono" style="width:22px;color:var(--mute)">' + (i + 1) + '</span><b style="flex:1">' + esc(s.a.name) + '</b><span style="width:90px;height:8px;background:rgba(127,127,127,.2)"><span style="display:block;height:100%;width:' + s.total * 10 + '%;background:linear-gradient(90deg,#ff7a3d,#ff2e3f)"></span></span><b style="width:34px;text-align:right">' + s.total.toFixed(1) + "</b></a>"; }).join("");
    },
    bars: function (D, key, n) {
      var w = wdata(D), c = {}; w.news.forEach(function (s) { (s[key] || []).forEach(function (x) { c[x] = (c[x] || 0) + 1; }); });
      var l = Object.keys(c).sort(function (a, b) { return c[b] - c[a]; }).slice(0, n || 6), m = c[l[0]] || 1;
      return l.map(function (x) { return '<a class="pk" href="#/lookup/' + encodeURIComponent(x) + '" style="text-decoration:none"><span>' + esc(x) + '</span><i><b style="width:' + c[x] / m * 100 + '%"></b></i><em>' + c[x] + "</em></a>"; }).join("") || '<p class="muted">No stories carry these tags yet.</p>';
    }
  };
  G.Risk = { widgets: WIDGETS, render: render, scoreActor: scoreActor, hwBest: hwBest, hwForecast: hwForecast, series: series };
  if (typeof module !== "undefined") module.exports = G.Risk;
})();
