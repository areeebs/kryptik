/* KRYPTIK background: a 3D particle structure that morphs as you scroll (constellation, rings,
   crystal, double helix) and bends away from the pointer. Also the sign in wordmark. No libraries. */
(function () {
  "use strict";
  var RM = matchMedia("(prefers-reduced-motion: reduce)").matches || localStorage.getItem("kryptik_calm") === "1";
  var DPR = Math.min(2, window.devicePixelRatio || 1);
  var mx = -999, my = -999, nx = 0, ny = 0, active = false;
  var COL = { r: [255, 46, 63], k: [255, 150, 140], b: [63, 140, 255], l: [140, 200, 255], p: [255, 122, 182], w: [240, 246, 255], d: [58, 78, 112] };
  function mix(a, b, t) { return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]; }
  function rnd(a) { return (Math.random() * 2 - 1) * (a || 1); }
  function gauss() { return (Math.random() + Math.random() + Math.random() - 1.5) / 1.5; }
  function dirv() { var a = Math.random() * 6.283, b = Math.acos(rnd()); return [Math.sin(b) * Math.cos(a), Math.sin(b) * Math.sin(a), Math.cos(b)]; }

  addEventListener("mousemove", function (e) { mx = e.clientX; my = e.clientY; nx = e.clientX / innerWidth - .5; ny = e.clientY / innerHeight - .5; active = true; }, { passive: true });
  addEventListener("mouseleave", function () { mx = my = -999; active = false; });
  addEventListener("touchmove", function (e) { var t = e.touches[0]; if (t) { mx = t.clientX; my = t.clientY; active = true; } }, { passive: true });
  addEventListener("touchend", function () { mx = my = -999; active = false; });

  /* ---------- 3D structure ---------- */
  var cv = document.getElementById("bg"), g = cv.getContext("2d"), W = 0, H = 0, P = [], N = 0;
  var PHI = (1 + Math.sqrt(5)) / 2, R0 = .46;
  var V = [[0, 1, PHI], [0, -1, PHI], [0, 1, -PHI], [0, -1, -PHI], [1, PHI, 0], [-1, PHI, 0], [1, -PHI, 0], [-1, -PHI, 0], [PHI, 0, 1], [-PHI, 0, 1], [PHI, 0, -1], [-PHI, 0, -1]].map(function (v) { var l = Math.hypot(v[0], v[1], v[2]); return [v[0] / l * R0, v[1] / l * R0, v[2] / l * R0]; });
  var E = []; for (var i = 0; i < 12; i++) for (var j = i + 1; j < 12; j++) if (Math.hypot(V[i][0] - V[j][0], V[i][1] - V[j][1], V[i][2] - V[j][2]) < R0 * 1.06) E.push([V[i], V[j]]);
  var CT = [0, -.52, 0], CB = [0, .52, 0], CQ = [[.3, 0, 0], [0, 0, .3], [-.3, 0, 0], [0, 0, -.3]];
  var CE = []; for (var q = 0; q < 4; q++) CE.push([CT, CQ[q]], [CB, CQ[q]], [CQ[q], CQ[(q + 1) % 4]]);
  var AX = [[1, 0, 0], [-1, 0, 0], [0, 1, 0], [0, -1, 0], [0, 0, 1], [0, 0, -1]];
  var RINGS = [{ R: .5, tx: .5, tz: 0 }, { R: .38, tx: 1.15, tz: .8 }, { R: .26, tx: -.6, tz: 1.6 }];

  function lerp3(a, b, t) { return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]; }
  function tgt0() { // constellation
    var r = Math.random(), c;
    if (r < .2) { var v = V[(Math.random() * 12) | 0]; return [v[0] + gauss() * .03, v[1] + gauss() * .03, v[2] + gauss() * .03, Math.random() < .08 ? COL.b : mix(COL.r, COL.k, Math.random() * .5)]; }
    if (r < .58) { var e = E[(Math.random() * E.length) | 0], p = lerp3(e[0], e[1], Math.random()); return [p[0], p[1], p[2], Math.random() < .1 ? COL.b : COL.r]; }
    if (r < .8) { var v2 = V[(Math.random() * 12) | 0], t = Math.random(); return [v2[0] * (1 - t), v2[1] * (1 - t), v2[2] * (1 - t), mix(COL.w, COL.r, 1 - t)]; }
    if (r < .93) { var d = dirv(), rad = .08 * Math.pow(Math.random(), .7); return [d[0] * rad, d[1] * rad, d[2] * rad, mix(COL.w, COL.k, Math.random() * .6)]; }
    var d2 = dirv(), r2 = R0 * (1.2 + Math.random() * .15); return [d2[0] * r2, d2[1] * r2, d2[2] * r2, mix(COL.d, COL.r, .35)];
  }
  function tgt1() { // three rings
    var q = Math.random();
    if (q < .84) { var ri = q < .4 ? 0 : q < .7 ? 1 : 2, R = RINGS[ri], a = Math.random() * 6.283, x = R.R * Math.cos(a), y = R.R * Math.sin(a), z = rnd(.012);
      var cx = Math.cos(R.tx), sx = Math.sin(R.tx), y1 = y * cx - z * sx, z1 = y * sx + z * cx, cz = Math.cos(R.tz), sz = Math.sin(R.tz), x2 = x * cz - y1 * sz, y2 = x * sz + y1 * cz;
      return [x2, y2, z1, ri === 1 ? mix(COL.b, COL.l, Math.random()) : mix(COL.r, COL.k, Math.random())]; }
    var d = dirv(), rad = .1 * Math.pow(Math.random(), .6); return [d[0] * rad, d[1] * rad, d[2] * rad, mix(COL.w, COL.b, Math.random() * .6)];
  }
  function tgt2() { // crystal
    var r = Math.random();
    if (r < .36) { var e = CE[(Math.random() * CE.length) | 0], p = lerp3(e[0], e[1], Math.random()); return [p[0] + rnd(.003), p[1] + rnd(.003), p[2] + rnd(.003), mix(COL.w, COL.l, Math.random() * .6)]; }
    if (r < .6) { var qd = (Math.random() * 4) | 0, top = Math.random() < .5 ? CT : CB, a = CQ[qd], b = CQ[(qd + 1) % 4], u = Math.random(), v = Math.random(); if (u + v > 1) { u = 1 - u; v = 1 - v; }
      return [top[0] + (a[0] - top[0]) * u + (b[0] - top[0]) * v, top[1] + (a[1] - top[1]) * u + (b[1] - top[1]) * v, top[2] + (a[2] - top[2]) * u + (b[2] - top[2]) * v, mix([30, 70, 130], COL.b, Math.random())]; }
    if (r < .72) { var d = dirv(), rad = .1 * Math.pow(Math.random(), .6); return [d[0] * rad, d[1] * rad, d[2] * rad, mix(COL.w, COL.r, Math.random() * .5)]; }
    if (r < .88) { var ax = AX[(Math.random() * 6) | 0], L = .5 + Math.pow(Math.random(), 1.6) * .6; return [ax[0] * L + rnd(.004), ax[1] * L + rnd(.004), ax[2] * L + rnd(.004), mix(COL.r, COL.k, 1 - (L - .5) / .6)]; }
    var an = Math.random() * 6.283; return [.68 * Math.cos(an), rnd(.012), .68 * Math.sin(an), mix(COL.d, COL.b, .5)];
  }
  function tgt3() { // double helix
    var r = Math.random(), t = (Math.random() * 2 - 1), turns = 3.2, ang = t * Math.PI * turns, y = t * .62;
    if (r < .38) return [.24 * Math.cos(ang) + rnd(.008), y, .24 * Math.sin(ang) + rnd(.008), mix(COL.r, COL.k, Math.random() * .5)];
    if (r < .76) return [.24 * Math.cos(ang + Math.PI) + rnd(.008), y, .24 * Math.sin(ang + Math.PI) + rnd(.008), mix(COL.b, COL.l, Math.random() * .5)];
    if (r < .92) { var u = Math.random(), a1 = [.24 * Math.cos(ang), y, .24 * Math.sin(ang)], a2 = [.24 * Math.cos(ang + Math.PI), y, .24 * Math.sin(ang + Math.PI)], p = lerp3(a1, a2, u); return [p[0], p[1], p[2], mix(COL.r, COL.b, u)]; }
    var d = dirv(), rad = .55 + Math.random() * .25; return [d[0] * rad * .7, d[1] * rad, d[2] * rad * .7, mix(COL.d, COL.r, .4)];
  }
  var GEN = [tgt0, tgt1, tgt2, tgt3];

  function fit() {
    W = innerWidth; H = innerHeight;
    cv.width = W * DPR; cv.height = H * DPR; cv.style.width = W + "px"; cv.style.height = H + "px";
    g.setTransform(DPR, 0, 0, DPR, 0, 0);
    N = W < 700 ? 1900 : 4400; P = [];
    for (var i = 0; i < N; i++) {
      var T = [GEN[0](), GEN[1](), GEN[2](), GEN[3]()];
      P.push({ T: T, x: rnd(1.2), y: rnd(.8), z: rnd(.5), vx: 0, vy: 0, vz: 0, ox: 0, oy: 0, s: Math.random() < .04 ? 2.6 : 1.5, ph: Math.random() * 6.283, c: T[0][3], dust: i % 9 === 0 });
    }
  }
  fit(); var rz; addEventListener("resize", function () { clearTimeout(rz); rz = setTimeout(function () { fit(); buildWord(); }, 180); });

  var scene = 0, kmul = 1, prog = 0, spin = 0;
  function setScene(s) {
    if (s === scene) return; scene = s; kmul = .55;
    if (RM) return;
    for (var i = 0; i < P.length; i++) { var p = P[i], l = Math.hypot(p.x, p.y, p.z) + .05, f = .04 + Math.random() * .07; p.vx += p.x / l * f + rnd(.03); p.vy += p.y / l * f + rnd(.03); p.vz += p.z / l * f + rnd(.03); }
  }
  var pbar = document.getElementById("prog");
  function onScroll() { var m = document.documentElement.scrollHeight - innerHeight; prog = m > 40 ? Math.min(1, scrollY / m) : 0; if (pbar) pbar.style.width = (prog * 100).toFixed(1) + "%"; setScene(Math.min(3, Math.floor(prog * 4 * .999))); }
  addEventListener("scroll", onScroll, { passive: true });

  var cr = [0, 0, 0];
  function field(t) {
    g.clearRect(0, 0, W, H);
    var locked = document.body.classList.contains("locked");
    if (true) { if (!field.cleared) { g.clearRect(0, 0, W, H); field.cleared = 1; } return; }
    field.cleared = 0;
    var alpha = locked ? .8 : .95, size = Math.min(W, H) * (locked ? .55 : .6);
    var ox = locked ? W * .5 : W * .64, oy = locked ? H * .62 : H * .52;
    kmul += (1 - kmul) * .02;
    if (!RM) spin += .0035;
    var yaw = spin + nx * .7 + prog * 1.5, pitch = -.25 + ny * .4;
    var cy = Math.cos(yaw), sy = Math.sin(yaw), cp = Math.cos(pitch), sp = Math.sin(pitch);
    for (var i = 0; i < P.length; i++) {
      var p = P[i], tg = P[i].T[scene], k = .05 * kmul;
      if (!RM) {
        var tx = tg[0], ty = tg[1], tz = tg[2];
        p.vx += (tx - p.x) * k + Math.sin(t / 900 + p.ph) * .0004; p.vy += (ty - p.y) * k + Math.cos(t / 1000 + p.ph) * .0004; p.vz += (tz - p.z) * k;
        p.vx *= .88; p.vy *= .88; p.vz *= .88; p.x += p.vx; p.y += p.vy; p.z += p.vz;
      } else { p.x = tg[0]; p.y = tg[1]; p.z = tg[2]; }
      var c = tg[3]; p.c = c;
      var x1 = p.x * cy + p.z * sy, z1 = -p.x * sy + p.z * cy, y1 = p.y * cp - z1 * sp, z2 = p.y * sp + z1 * cp;
      var persp = 1 / (1.9 - z2 * .8), sx = ox + x1 * size * persp * 1.9, syy = oy + y1 * size * persp * 1.9;
      var dx = sx + p.ox - mx, dy = syy + p.oy - my, d2 = dx * dx + dy * dy;
      if (d2 < 19600) { var d = Math.sqrt(d2) || 1, f = (140 - d) / 140; p.ox += dx / d * f * 3; p.oy += dy / d * f * 3; }
      p.ox *= .9; p.oy *= .9;
      var a = alpha * (p.dust ? .4 : .6 + .4 * (z2 + .6) / 1.2) * (RM ? 1 : .8 + .2 * Math.sin(t / 700 + p.ph));
      g.fillStyle = "rgba(" + (c[0] | 0) + "," + (c[1] | 0) + "," + (c[2] | 0) + "," + Math.max(.05, Math.min(1, a)) + ")";
      var s = p.s * 1.1 * (.6 + persp); g.fillRect(sx + p.ox, syy + p.oy, s, s);
    }
  }

  /* ---------- sign in wordmark ---------- */
  var wc = document.getElementById("word"), wg = wc.getContext("2d"), WP = [], wordOn = true, blast = 0, WB = null;
  function buildWord() {
    WP = []; WB = null;
    var w = innerWidth, h = innerHeight;
    var WD = Math.min(DPR, 1.25); wc.width = w * WD; wc.height = h * WD; wc.style.width = w + "px"; wc.style.height = h + "px";
    wg.setTransform(WD, 0, 0, WD, 0, 0);
    // KRYPTIK spread wide across the screen with even gaps, like the portfolio name
    var L = "KRYPTIK".split(""), total = w * (w < 700 ? .9 : .86);
    var o = document.createElement("canvas"), og = o.getContext("2d");
    og.font = '800 100px "Barlow Condensed", "Arial Narrow", Impact, sans-serif';
    var ws = L.map(function (c) { return og.measureText(c).width / 100; }), sum = ws.reduce(function (a, c) { return a + c; }, 0);
    var gapR = .2, fs = Math.min(total / (sum + gapR * (L.length - 1)), h * (w < 700 ? .2 : .36) / .72);
    var gap = gapR * fs, tw = sum * fs + gap * (L.length - 1);
    o.width = Math.ceil(tw + 8); o.height = Math.ceil(fs * .9);
    og = o.getContext("2d"); og.font = '800 ' + fs + 'px "Barlow Condensed", "Arial Narrow", Impact, sans-serif';
    og.fillStyle = "#fff"; og.textBaseline = "alphabetic";
    var x0 = 4; L.forEach(function (c, i) { og.fillText(c, x0, fs * .78); x0 += ws[i] * fs + gap; });
    var d = og.getImageData(0, 0, o.width, o.height).data, pts = [];
    for (var y = 0; y < o.height; y += 1) for (var x = 0; x < o.width; x += 1) if (d[(y * o.width + x) * 4 + 3] > 128) pts.push([x, y]);
    var N = w < 700 ? 3000 : 7500, ox = (w - o.width) / 2, oy = Math.max(h * .06, (h - (o.height + (w < 700 ? 190 : 200))) / 2), hot = [];
    var zz = parseFloat(getComputedStyle(document.documentElement).zoom) || 1; var gy0 = 1e9, gy1 = 0, gx0 = 1e9, gx1 = 0; pts.forEach(function (q) { if (q[1] < gy0) gy0 = q[1]; if (q[1] > gy1) gy1 = q[1]; if (q[0] < gx0) gx0 = q[0]; if (q[0] > gx1) gx1 = q[0]; }); window.LG_WB = (oy + gy1) * zz; window.LG_WT = (oy + gy0) * zz; window.LG_WX = ox + gx0; window.LG_WW = gx1 - gx0; document.documentElement.style.setProperty('--wb', (oy + gy1) + 'px');
    for (var k = 0; k < 24; k++) hot.push(pts[(Math.random() * pts.length) | 0]);
    for (var i = 0; i < N; i++) {
      var p = pts[(Math.random() * pts.length) | 0], dmin = 9999, c = COL.r;
      for (var q = 0; q < hot.length; q++) { var dd = Math.hypot(p[0] - hot[q][0], p[1] - hot[q][1]); if (dd < dmin) dmin = dd; }
      var rr = fs * .1;
      if (dmin < rr) c = mix(COL.w, COL.r, Math.min(1, dmin / rr)); else if (Math.random() < .07) c = COL.b; else if (Math.random() < .1) c = COL.p;
      WP.push({
        hx: ox + p[0] + (Math.random() - .5) * 5, hy: oy + p[1] + (Math.random() - .5) * 5,
        x: w / 2 + (Math.random() - .5) * w * 1.2, y: oy + (Math.random() - .5) * h * .9, vx: 0, vy: 0,
        c: c, s: Math.random() < .05 ? 4 : 2 + Math.random() * 1.2, ph: Math.random() * 6.28
      });
    }
  }
  function drawWord(t) {
    wg.clearRect(0, 0, innerWidth, innerHeight);
    if (WB && blast === 0) wg.drawImage(WB, 0, 0, innerWidth, innerHeight);
    for (var i = 0; i < WP.length; i++) {
      var p = WP[i];
      var dx = p.x - mx, dy = p.y - my, d2 = dx * dx + dy * dy, near = d2 < 62500;
      if (!RM) {
        if (near) { var d = Math.sqrt(d2) || 1, f = (250 - d) / 250; f *= f * 1.4; p.vx += dx / d * f * 11 - dy / d * f * 4; p.vy += dy / d * f * 11 + dx / d * f * 4; }
        var k = blast > 0 ? 0 : .026;
        p.vx += (p.hx - p.x) * k + Math.sin(t / 700 + p.ph) * .035; p.vy += (p.hy - p.y) * k + Math.cos(t / 800 + p.ph) * .035;
        p.vx *= .915; p.vy *= .915; p.x += p.vx; p.y += p.vy;
      } else { p.x = p.hx; p.y = p.hy; }
      if (near) { var c = mix(COL.w, p.c, Math.min(1, Math.sqrt(d2) / 250)); wg.fillStyle = "rgb(" + (c[0] | 0) + "," + (c[1] | 0) + "," + (c[2] | 0) + ")"; }
      else { if (!p.cs) p.cs = "rgb(" + (p.c[0] | 0) + "," + (p.c[1] | 0) + "," + (p.c[2] | 0) + ")"; if (wg.fillStyle !== p.cs) wg.fillStyle = p.cs; }
      wg.fillRect(p.x, p.y, p.s, p.s);
    }
    if (blast > 0) blast--;
  }

  var raf;
  function loop(t) {
    raf = requestAnimationFrame(loop);
    if (document.hidden || window.__bgPause) return;
    field(t);
    if (wordOn) drawWord(t);
  }
  if (document.fonts && document.fonts.load) {
    document.fonts.load("800 100px 'Barlow Condensed'").then(function () { try { buildWord(); } catch (e) { console.error("word", e); } }, buildWord);
  } else buildWord();
  onScroll(); loop(0);

  window.KBG = {
    pause: function (on) { window.__bgPause = !!on; },
    burst: function () {
      blast = 90;
      for (var i = 0; i < WP.length; i++) { var p = WP[i], a = Math.atan2(p.y - innerHeight * .3, p.x - innerWidth / 2), s = 6 + Math.random() * 14; p.vx += Math.cos(a) * s; p.vy += Math.sin(a) * s; }
      setTimeout(function () { wordOn = false; wc.style.display = "none"; }, 900);
    },
    show: function () { wordOn = true; wc.style.display = ""; buildWord(); },
    rescroll: onScroll
  };
})();
