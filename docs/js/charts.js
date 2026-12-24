/* KRYPTIK charts: small, dependency free, hover tooltips on everything. */
(function () {
  "use strict";
  var PAL = ["#ff2e3f", "#3f8cff", "#ff7ab6", "#8fc8ff", "#ff9a8a", "#9b8cff", "#3ddc97", "#4fe0e0", "#c2584d", "#8497ad"];
  var NS = "http://www.w3.org/2000/svg";
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function fmt(n) { return Number(n).toLocaleString("en-US"); }

  /* ---------- tooltip ---------- */
  var tip = document.createElement("div"); tip.className = "tip"; tip.hidden = true; document.body.appendChild(tip);
  document.addEventListener("mousemove", function (e) {
    var t = e.target.closest && e.target.closest("[data-tip]");
    if (!t) { tip.hidden = true; return; }
    tip.textContent = t.getAttribute("data-tip"); tip.hidden = false;
    var w = tip.offsetWidth, x = e.clientX + 14; if (x + w > innerWidth - 8) x = e.clientX - w - 14;
    tip.style.transform = "translate(" + x + "px," + (e.clientY + 16) + "px)";
  });
  document.addEventListener("mouseleave", function () { tip.hidden = true; });

  /* ---------- donut ---------- */
  function donut(items, o) {
    o = o || {}; var S = o.size || 190, R = S / 2 - 8, r = R * .64, cx = S / 2, cy = S / 2;
    var total = items.reduce(function (a, b) { return a + b.value; }, 0) || 1, a0 = -Math.PI / 2, paths = "", leg = "";
    items.forEach(function (it, i) {
      var col = it.color || PAL[i % PAL.length], frac = it.value / total, a1 = a0 + frac * Math.PI * 2 - (items.length > 1 ? .012 : 0);
      if (frac > .9999) a1 = a0 + Math.PI * 2 - .0001;
      var large = a1 - a0 > Math.PI ? 1 : 0;
      var x0 = cx + R * Math.cos(a0), y0 = cy + R * Math.sin(a0), x1 = cx + R * Math.cos(a1), y1 = cy + R * Math.sin(a1);
      var x2 = cx + r * Math.cos(a1), y2 = cy + r * Math.sin(a1), x3 = cx + r * Math.cos(a0), y3 = cy + r * Math.sin(a0);
      var tipText = it.label + ": " + fmt(it.value) + " (" + Math.round(frac * 100) + "%)";
      paths += '<path class="seg" d="M' + x0 + " " + y0 + " A" + R + " " + R + " 0 " + large + " 1 " + x1 + " " + y1 + " L" + x2 + " " + y2 +
        " A" + r + " " + r + " 0 " + large + " 0 " + x3 + " " + y3 + 'Z" fill="' + col + '" data-tip="' + esc(tipText) + '" style="--i:' + i + '"/>';
      var tag = it.href ? "a href=\"" + esc(it.href) + "\"" : "span";
      leg += "<" + tag + ' class="lg-i"><i style="background:' + col + '"></i>' + esc(it.label) + "<b>" + fmt(it.value) + "</b></" + (it.href ? "a" : "span") + ">";
      a0 += frac * Math.PI * 2;
    });
    var center = o.center ? '<text x="' + cx + '" y="' + (cy + 2) + '" text-anchor="middle" class="dn-big">' + esc(o.center.big) + '</text><text x="' + cx + '" y="' + (cy + 20) + '" text-anchor="middle" class="dn-sm">' + esc(o.center.small) + "</text>" : "";
    return '<div class="donut"><svg viewBox="0 0 ' + S + " " + S + '" width="' + S + '" height="' + S + '" role="img" aria-label="' + esc(o.label || "Chart") + '">' + paths + center + "</svg><div class=\"lg\">" + leg + "</div></div>";
  }

  /* ---------- horizontal bars ---------- */
  function bars(items, o) {
    o = o || {}; var max = o.max || Math.max.apply(null, items.map(function (i) { return i.value; }).concat([1]));
    return '<div class="hb">' + items.map(function (it, i) {
      var col = it.color || o.color || PAL[0], w = Math.max(1.5, it.value / max * 100);
      var inner = '<span class="hb-l">' + esc(it.label) + '</span><span class="hb-t"><span class="hb-f" style="width:' + w + "%;background:" + col + ";--i:" + i + '"></span></span><span class="hb-v">' + (it.text || fmt(it.value)) + "</span>";
      var tipT = esc(it.tip || (it.label + ": " + fmt(it.value)));
      return it.href ? '<a class="hb-r" href="' + esc(it.href) + '" data-tip="' + tipT + '">' + inner + "</a>" : '<div class="hb-r" data-tip="' + tipT + '">' + inner + "</div>";
    }).join("") + "</div>";
  }

  /* ---------- area / columns ---------- */
  function area(pts, o) {
    o = o || {}; var W = o.width || 640, H = o.height || 170, pl = 30, pr = 8, pt = 12, pb = 24, col = o.color || PAL[0];
    var max = Math.max.apply(null, pts.map(function (p) { return p[1]; }).concat([1]));
    var step = (W - pl - pr) / Math.max(1, pts.length - 1);
    var xy = pts.map(function (p, i) { return [pl + i * step, pt + (H - pt - pb) * (1 - p[1] / max)]; });
    var line = xy.map(function (p, i) { return (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1); }).join(" ");
    var fill = line + " L" + xy[xy.length - 1][0] + " " + (H - pb) + " L" + xy[0][0] + " " + (H - pb) + "Z";
    var id = "ar" + Math.random().toString(36).slice(2, 7), grid = "";
    for (var k = 0; k <= 3; k++) { var gy = pt + (H - pt - pb) * k / 3; grid += '<line x1="' + pl + '" x2="' + (W - pr) + '" y1="' + gy + '" y2="' + gy + '" class="gl"/><text x="' + (pl - 6) + '" y="' + (gy + 3) + '" text-anchor="end" class="ax">' + Math.round(max * (1 - k / 3)) + "</text>"; }
    var labels = pts.map(function (p, i) { return i % Math.ceil(pts.length / 7) === 0 || i === pts.length - 1 ? '<text x="' + xy[i][0] + '" y="' + (H - 6) + '" text-anchor="middle" class="ax">' + esc(o.fmtX ? o.fmtX(p[0]) : p[0]) + "</text>" : ""; }).join("");
    var dots = xy.map(function (p, i) { return '<g><rect x="' + (p[0] - step / 2) + '" y="0" width="' + step + '" height="' + H + '" fill="transparent" data-tip="' + esc((o.fmtX ? o.fmtX(pts[i][0]) : pts[i][0]) + ": " + fmt(pts[i][1]) + (o.unit ? " " + o.unit : "")) + '"/><circle cx="' + p[0] + '" cy="' + p[1] + '" r="3.2" fill="' + col + '" class="dot"/></g>'; }).join("");
    return '<svg class="area" viewBox="0 0 ' + W + " " + H + '" preserveAspectRatio="none" role="img" aria-label="' + esc(o.label || "Trend") + '"><defs><linearGradient id="' + id + '" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="' + col + '" stop-opacity=".42"/><stop offset="1" stop-color="' + col + '" stop-opacity="0"/></linearGradient></defs>' +
      grid + '<path d="' + fill + '" fill="url(#' + id + ')" class="af"/><path d="' + line + '" fill="none" stroke="' + col + '" stroke-width="2.2" stroke-linejoin="round" class="al"/>' + dots + labels + "</svg>";
  }
  function columns(pts, o) {
    o = o || {}; var W = o.width || 640, H = o.height || 170, pl = 30, pr = 8, pt = 12, pb = 24, col = o.color || PAL[0];
    var max = Math.max.apply(null, pts.map(function (p) { return p[1]; }).concat([1])), bw = (W - pl - pr) / pts.length, grid = "";
    for (var k = 0; k <= 3; k++) { var gy = pt + (H - pt - pb) * k / 3; grid += '<line x1="' + pl + '" x2="' + (W - pr) + '" y1="' + gy + '" y2="' + gy + '" class="gl"/><text x="' + (pl - 6) + '" y="' + (gy + 3) + '" text-anchor="end" class="ax">' + Math.round(max * (1 - k / 3)) + "</text>"; }
    var bs = pts.map(function (p, i) {
      var h = (H - pt - pb) * p[1] / max, x = pl + i * bw + bw * .16, w = bw * .68, lab = o.fmtX ? o.fmtX(p[0]) : p[0];
      return '<rect class="col" x="' + x + '" y="' + (H - pb - h) + '" width="' + w + '" height="' + Math.max(h, 1) + '" rx="2" fill="' + col + '" style="--i:' + i + '" data-tip="' + esc(lab + ": " + fmt(p[1]) + (o.unit ? " " + o.unit : "")) + '"/>' +
        (i % Math.ceil(pts.length / 8) === 0 || i === pts.length - 1 ? '<text x="' + (x + w / 2) + '" y="' + (H - 6) + '" text-anchor="middle" class="ax">' + esc(lab) + "</text>" : "");
    }).join("");
    return '<svg class="area" viewBox="0 0 ' + W + " " + H + '" preserveAspectRatio="none" role="img" aria-label="' + esc(o.label || "Chart") + '">' + grid + bs + "</svg>";
  }
  function spark(vals, col) {
    var max = Math.max.apply(null, vals.concat([1])), W = 90, H = 26, step = W / Math.max(1, vals.length - 1);
    var d = vals.map(function (v, i) { return (i ? "L" : "M") + (i * step).toFixed(1) + " " + (H - 2 - (H - 4) * v / max).toFixed(1); }).join(" ");
    return '<svg class="spark" viewBox="0 0 ' + W + " " + H + '" aria-hidden="true"><path d="' + d + '" fill="none" stroke="' + (col || PAL[0]) + '" stroke-width="1.8" stroke-linejoin="round"/></svg>';
  }
  function ring(pct, label, col) {
    var R = 34, C = 2 * Math.PI * R;
    return '<svg class="ring" viewBox="0 0 84 84" role="img" aria-label="' + esc(label) + '"><circle cx="42" cy="42" r="' + R + '" class="rb"/><circle cx="42" cy="42" r="' + R + '" class="rf" stroke="' + (col || PAL[0]) + '" stroke-dasharray="' + (C * pct / 100) + " " + C + '" transform="rotate(-90 42 42)"/><text x="42" y="47" text-anchor="middle" class="rt">' + Math.round(pct) + "%</text></svg>";
  }

  /* ---------- radar (hero) ---------- */
  function radar(canvas, blips, onPick) {
    var g = canvas.getContext("2d"), S = 0, DPR = Math.min(2, window.devicePixelRatio || 1), ang = -1.2, hover = null, alive = true;
    var RM = matchMedia("(prefers-reduced-motion: reduce)").matches;
    function fit() { var r = canvas.getBoundingClientRect(); S = r.width; canvas.width = S * DPR; canvas.height = S * DPR; g.setTransform(DPR, 0, 0, DPR, 0, 0); }
    fit(); var ro = new ResizeObserver(fit); ro.observe(canvas);
    function pos(b) { var R = S / 2 - 14, rr = (.18 + b.r * .78) * R; return [S / 2 + Math.cos(b.a) * rr, S / 2 + Math.sin(b.a) * rr]; }
    canvas.addEventListener("mousemove", function (e) {
      var rc = canvas.getBoundingClientRect(), x = e.clientX - rc.left, y = e.clientY - rc.top; hover = null;
      for (var i = 0; i < blips.length; i++) { var p = pos(blips[i]); if (Math.hypot(p[0] - x, p[1] - y) < 11) { hover = blips[i]; break; } }
      canvas.style.cursor = hover ? "pointer" : "default";
      if (hover) { canvas.setAttribute("data-tip", hover.tip); } else canvas.removeAttribute("data-tip");
    });
    canvas.addEventListener("mouseleave", function () { hover = null; canvas.removeAttribute("data-tip"); });
    canvas.addEventListener("click", function () { if (hover && onPick) onPick(hover); });
    function draw() {
      if (!alive || !canvas.isConnected) { alive = false; ro.disconnect(); return; }
      requestAnimationFrame(draw);
      if (document.hidden || !S) return;
      g.clearRect(0, 0, S, S); var c = S / 2, R = S / 2 - 14;
      for (var k = 1; k <= 4; k++) { g.strokeStyle = "rgba(255,90,100," + (k === 4 ? .32 : .14) + ")"; g.lineWidth = 1; g.beginPath(); g.arc(c, c, R * k / 4, 0, 6.283); g.stroke(); }
      g.strokeStyle = "rgba(255,90,100,.12)"; for (var d = 0; d < 12; d++) { var a = d * Math.PI / 6; g.beginPath(); g.moveTo(c, c); g.lineTo(c + Math.cos(a) * R, c + Math.sin(a) * R); g.stroke(); }
      if (!RM) ang += .012;
      var grad = g.createConicGradient ? g.createConicGradient(ang - 1.1, c, c) : null;
      if (grad) { grad.addColorStop(0, "rgba(255,46,63,0)"); grad.addColorStop(.17, "rgba(255,46,63,.32)"); grad.addColorStop(.175, "rgba(255,46,63,0)"); grad.addColorStop(1, "rgba(255,46,63,0)"); g.fillStyle = grad; g.beginPath(); g.arc(c, c, R, 0, 6.283); g.fill(); }
      g.strokeStyle = "rgba(255,46,63,.85)"; g.lineWidth = 1.6; g.beginPath(); g.moveTo(c, c); g.lineTo(c + Math.cos(ang) * R, c + Math.sin(ang) * R); g.stroke();
      for (var i = 0; i < blips.length; i++) {
        var b = blips[i], p = pos(b), diff = ((ang - b.a) % 6.283 + 6.283) % 6.283, glow = RM ? .6 : Math.max(0, 1 - diff / 3.2), hv = hover === b;
        g.fillStyle = b.color; g.globalAlpha = .35 + glow * .65;
        g.beginPath(); g.arc(p[0], p[1], (hv ? 6.5 : 3.4) + glow * 2.4, 0, 6.283); g.fill();
        if (glow > .6 || hv) { g.globalAlpha = .25; g.beginPath(); g.arc(p[0], p[1], 11 + glow * 5, 0, 6.283); g.fill(); }
        g.globalAlpha = 1;
      }
      g.fillStyle = "#ff2e3f"; g.beginPath(); g.arc(c, c, 3, 0, 6.283); g.fill();
    }
    draw();
  }

  window.Charts = { donut: donut, bars: bars, area: area, columns: columns, spark: spark, ring: ring, radar: radar, PAL: PAL, esc: esc, fmt: fmt };
})();
