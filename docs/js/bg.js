/* KRYPTIK background: a field that reacts to the pointer, the sign in wordmark made of particles,
   and the ring cursor. No libraries. */
(function () {
  "use strict";
  var RM = matchMedia("(prefers-reduced-motion: reduce)").matches;
  var fine = matchMedia("(pointer: fine)").matches;
  var DPR = Math.min(2, window.devicePixelRatio || 1);
  var mx = -999, my = -999, active = false;
  var COL = { y: [255, 210, 63], r: [255, 84, 70], b: [74, 163, 255], p: [255, 122, 182], w: [236, 244, 255] };

  addEventListener("mousemove", function (e) { mx = e.clientX; my = e.clientY; active = true; }, { passive: true });
  addEventListener("mouseleave", function () { mx = my = -999; active = false; });
  addEventListener("touchmove", function (e) { var t = e.touches[0]; if (t) { mx = t.clientX; my = t.clientY; active = true; } }, { passive: true });
  addEventListener("touchend", function () { mx = my = -999; active = false; });

  /* ---------- ring cursor ---------- */
  var cur = document.getElementById("cur"), cx = -100, cy = -100;
  if (fine && cur) {
    document.body.classList.add("has-cur");
    document.addEventListener("mouseover", function (e) {
      cur.classList.toggle("hot", !!e.target.closest("a,button,input,select,summary,[data-go],.pill,tr[data-go]"));
    });
  }

  /* ---------- ambient field ---------- */
  var cv = document.getElementById("bg"), g = cv.getContext("2d"), W = 0, H = 0, P = [];
  function mix(a, b, t) { return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]; }
  function fit() {
    W = innerWidth; H = innerHeight;
    cv.width = W * DPR; cv.height = H * DPR; cv.style.width = W + "px"; cv.style.height = H + "px";
    g.setTransform(DPR, 0, 0, DPR, 0, 0);
    var n = Math.max(40, Math.min(150, Math.round(W * H / 15000)));
    P = [];
    for (var i = 0; i < n; i++) {
      var k = Math.random();
      P.push({ x: Math.random() * W, y: Math.random() * H, vx: (Math.random() - .5) * .25, vy: (Math.random() - .5) * .25,
        c: k < .08 ? COL.r : k < .2 ? COL.b : k < .26 ? COL.p : COL.y, s: Math.random() * 1.4 + .5, d: Math.random() * .6 + .4 });
    }
  }
  fit(); var rz; addEventListener("resize", function () { clearTimeout(rz); rz = setTimeout(function () { fit(); buildWord(); }, 160); });

  var t0 = 0;
  function field(t) {
    g.clearRect(0, 0, W, H);
    var locked = document.body.classList.contains("locked");
    var dim = locked ? .5 : 1;
    for (var i = 0; i < P.length; i++) {
      var p = P[i];
      if (!RM) {
        p.x += p.vx; p.y += p.vy;
        if (p.x < -20) p.x = W + 20; else if (p.x > W + 20) p.x = -20;
        if (p.y < -20) p.y = H + 20; else if (p.y > H + 20) p.y = -20;
        var dx = p.x - mx, dy = p.y - my, d2 = dx * dx + dy * dy;
        if (d2 < 22500) { var d = Math.sqrt(d2) || 1, f = (150 - d) / 150; p.x += dx / d * f * 2.4; p.y += dy / d * f * 2.4; }
      }
    }
    g.lineWidth = 1;
    for (var a = 0; a < P.length; a++) {
      var A = P[a];
      for (var b = a + 1; b < P.length; b++) {
        var B = P[b], ddx = A.x - B.x, ddy = A.y - B.y, dd = ddx * ddx + ddy * ddy;
        if (dd < 11000) {
          var al = (1 - dd / 11000) * .16 * dim;
          g.strokeStyle = "rgba(120,160,210," + al + ")";
          g.beginPath(); g.moveTo(A.x, A.y); g.lineTo(B.x, B.y); g.stroke();
        }
      }
      if (active) {
        var mdx = A.x - mx, mdy = A.y - my, md = mdx * mdx + mdy * mdy;
        if (md < 32000) {
          var ma = (1 - md / 32000) * .55;
          g.strokeStyle = "rgba(255,210,63," + ma + ")";
          g.beginPath(); g.moveTo(A.x, A.y); g.lineTo(mx, my); g.stroke();
        }
      }
    }
    for (var j = 0; j < P.length; j++) {
      var q = P[j], pulse = RM ? 1 : .75 + .25 * Math.sin(t / 900 + j);
      g.fillStyle = "rgba(" + q.c[0] + "," + q.c[1] + "," + q.c[2] + "," + (q.d * pulse * .85 * dim) + ")";
      g.beginPath(); g.arc(q.x, q.y, q.s, 0, 6.283); g.fill();
    }
  }

  /* ---------- sign in wordmark ---------- */
  var wc = document.getElementById("word"), wg = wc.getContext("2d"), WP = [], wordOn = true, blast = 0;
  function buildWord() {
    WP = [];
    var w = innerWidth, h = innerHeight;
    wc.width = w * DPR; wc.height = h * DPR; wc.style.width = w + "px"; wc.style.height = h + "px";
    wg.setTransform(DPR, 0, 0, DPR, 0, 0);
    var size = Math.min(w * (w < 700 ? .27 : .2), 250), cy0 = h * (w < 700 ? .2 : .27);
    var o = document.createElement("canvas"), ow = 900, oh = 300; o.width = ow; o.height = oh;
    var og = o.getContext("2d");
    og.fillStyle = "#fff"; og.textAlign = "center"; og.textBaseline = "middle";
    og.font = "800 250px 'Barlow Condensed', 'Arial Narrow', sans-serif";
    if (og.letterSpacing !== undefined) og.letterSpacing = "14px";
    og.fillText("KRYPTIK", ow / 2, oh / 2 + 8);
    var d = og.getImageData(0, 0, ow, oh).data, pts = [];
    for (var y = 0; y < oh; y += 2) for (var x = 0; x < ow; x += 2) if (d[(y * ow + x) * 4 + 3] > 140) pts.push([x, y]);
    var sc = size / 250 * 1.0, step = pts.length > 5200 ? Math.ceil(pts.length / 5200) : 1;
    for (var i = 0; i < pts.length; i += step) {
      var p = pts[i], r = Math.random();
      WP.push({
        hx: w / 2 + (p[0] - ow / 2) * sc, hy: cy0 + (p[1] - oh / 2) * sc,
        x: w / 2 + (Math.random() - .5) * w * 1.2, y: cy0 + (Math.random() - .5) * h * .9, vx: 0, vy: 0,
        c: r < .08 ? COL.b : r < .14 ? COL.p : r < .22 ? COL.y : COL.r, s: Math.random() * 1.1 + 1, ph: Math.random() * 6.28
      });
    }
  }
  function drawWord(t) {
    wg.clearRect(0, 0, innerWidth, innerHeight);
    for (var i = 0; i < WP.length; i++) {
      var p = WP[i];
      var dx = p.x - mx, dy = p.y - my, d2 = dx * dx + dy * dy, near = d2 < 16900;
      if (!RM) {
        if (near) { var d = Math.sqrt(d2) || 1, f = (130 - d) / 130; p.vx += dx / d * f * 3.2; p.vy += dy / d * f * 3.2; }
        var k = blast > 0 ? 0 : .045;
        p.vx += (p.hx - p.x) * k + Math.sin(t / 700 + p.ph) * .015; p.vy += (p.hy - p.y) * k + Math.cos(t / 800 + p.ph) * .015;
        p.vx *= .86; p.vy *= .86; p.x += p.vx; p.y += p.vy;
      } else { p.x = p.hx; p.y = p.hy; }
      var c = p.c;
      if (near) c = mix(COL.w, p.c, Math.min(1, Math.sqrt(d2) / 130));
      wg.fillStyle = "rgb(" + (c[0] | 0) + "," + (c[1] | 0) + "," + (c[2] | 0) + ")";
      wg.fillRect(p.x, p.y, p.s, p.s);
    }
    if (blast > 0) blast--;
  }

  var raf;
  function loop(t) {
    raf = requestAnimationFrame(loop);
    if (document.hidden) return;
    field(t);
    if (wordOn) drawWord(t);
    if (fine && cur) { cx += (mx - cx) * .2; cy += (my - cy) * .2; cur.style.transform = "translate(" + cx + "px," + cy + "px) translate(-50%,-50%)"; }
  }
  if (document.fonts && document.fonts.load) {
    document.fonts.load("800 100px 'Barlow Condensed'").then(function () { buildWord(); }, buildWord);
  } else buildWord();
  loop(0);

  window.KBG = {
    burst: function () {
      blast = 90;
      for (var i = 0; i < WP.length; i++) { var p = WP[i], a = Math.atan2(p.y - innerHeight * .3, p.x - innerWidth / 2), s = 6 + Math.random() * 14; p.vx += Math.cos(a) * s; p.vy += Math.sin(a) * s; }
      setTimeout(function () { wordOn = false; wc.style.display = "none"; }, 900);
    },
    show: function () { wordOn = true; wc.style.display = ""; buildWord(); }
  };
})();
