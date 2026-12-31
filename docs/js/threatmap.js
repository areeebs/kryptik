if (/[?&]embed=1/.test(location.search)) document.documentElement.classList.add("embed");
else if (window.top === window) { location.replace("./#/map"); } /* the map lives inside the platform */
(function () {
"use strict";
var $ = function (s, r) { return (r || document).querySelector(s); };
var esc = function (s) { return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); };
var RM = matchMedia("(prefers-reduced-motion: reduce)").matches, DPR = Math.min(1.5, window.devicePixelRatio || 1);
var K = null;

/* ---------- geometry: Natural Earth (public domain) through world-atlas, Miller projection, no libraries ---------- */
function decode(topo, name) {
  var tr = topo.transform, sc = tr.scale, tl = tr.translate;
  var arcs = topo.arcs.map(function (a) { var x = 0, y = 0; return a.map(function (p) { x += p[0]; y += p[1]; return [x * sc[0] + tl[0], y * sc[1] + tl[1]]; }); });
  function ring(idx) { var out = []; idx.forEach(function (i) { var a = i < 0 ? arcs[~i].slice().reverse() : arcs[i]; if (out.length) a = a.slice(1); out = out.concat(a); }); return out; }
  return topo.objects[name].geometries.map(function (g) { var polys = g.type === "Polygon" ? [g.arcs] : g.type === "MultiPolygon" ? g.arcs : []; return { id: +g.id || 0, name: (g.properties || {}).name || "", polys: polys.map(function (p) { return p.map(ring); }) }; });
}
function proj(lon, lat) { var l = lon * Math.PI / 180, p = lat * Math.PI / 180; return [l, -1.25 * Math.log(Math.tan(Math.PI / 4 + 0.4 * p))]; }
var XMAX = Math.PI, YTOP = proj(0, 84)[1], YBOT = proj(0, -58)[1];
var GEO = [], OUTLINE, GRAT;
var CT = { 616: [19.5, 52], 36: [147, -30], 840: [-98, 39], 376: [35, 31.5], 364: [53, 33], 804: [31, 49], 643: [60, 58], 702: [103.8, 1.35], 196: [33.2, 35], 156: [104, 35], 408: [127, 40], 400: [36.5, 31], 642: [25, 45.8], 414: [47.6, 29.3], 276: [10.4, 51.2], 826: [-2, 54], 356: [78, 22], 76: [-52, -10], 392: [138, 36], 112: [28, 53.5], 428: [24.6, 56.9], 440: [23.9, 55.3], 608: [122, 12.5], 124: [-100, 57], 250: [2.5, 46.5], 380: [12.5, 42.5], 410: [127.8, 36.3] };
var ISO = { US: 840, GB: 826, DE: 276, CA: 124, BR: 76, FR: 250, IT: 380, IN: 356, AU: 36, ES: 724, NL: 528, JP: 392, MX: 484, TR: 792, PL: 616, ID: 360, SG: 702, ZA: 710, AR: 32, CO: 170, CH: 756, BE: 56, SE: 752, TH: 764, MY: 458, PH: 608, TW: 158, KR: 410, CN: 156, RU: 643, UA: 804, IL: 376, IR: 364, SA: 682, AE: 784, EG: 818, NG: 566, KE: 404, PK: 586, BD: 50, VN: 704, CL: 152, PE: 604, AT: 40, DK: 208, NO: 578, FI: 246, IE: 372, PT: 620, GR: 300, CZ: 203, HU: 348, RO: 642, BG: 100, HR: 191, RS: 688, SK: 703, SI: 705, LT: 440, LV: 428, EE: 233, NZ: 554, HK: 344, QA: 634, KW: 414, JO: 400, LB: 422, MA: 504, DZ: 12, TN: 788, GH: 288, ET: 231, TZ: 834, UG: 800, LK: 144, NP: 524, KZ: 398, BY: 112, CY: 196, IS: 352, LU: 442, MT: 470, EC: 218, VE: 862, UY: 858, PA: 591, CR: 188, DO: 214, GT: 320, BO: 68, PY: 600, CU: 192, OM: 512, BH: 48, IQ: 368, SY: 760, AF: 4, MM: 104, KH: 116, LA: 418, MN: 496, UZ: 860, AZ: 31, GE: 268, AM: 51, AL: 8, BA: 70, MK: 807, MD: 498, ME: 499, BN: 96, ZW: 716, ZM: 894, MZ: 508, AO: 24, SN: 686, CI: 384, CM: 120, SD: 729, LY: 434, YE: 887, PS: 275, KP: 408, TT: 780, JM: 388, MU: 480, NA: 516, BW: 72, RW: 646, SO: 706 }, A2 = {};
Object.keys(ISO).forEach(function (k) { A2[ISO[k]] = k; });
function a2of(id) { return A2[id] || ""; }
var TECH = { ransom: ["Ransomware, data encrypted for impact", "T1486"], supplier: ["Supply chain or third-party compromise", "T1195"], ddos: ["Network denial of service", "T1498"], skim: ["Web skimming, malicious script on checkout", "T1059.007"], phish: ["Phishing", "T1566"], ai: ["AI-agent assisted intrusion", ""], filing: ["Breach notice filed with a regulator", ""], breach: ["Data stolen or exposed", ""], malware: ["Malware", ""], outage: ["Service outage", ""], hacktivism: ["Hacktivism, defacement or denial of service", "T1491"], aisys: ["Attack on an AI system", ""], state: ["State-linked activity", ""], attack: ["Cyber attack, method not reported", ""] };
var GUIDE = {
  ai: ["Patch known flaws fast, because automated tools find them quickly. Limit what is exposed to the internet and what any AI agent or service account can reach.", "Many fast, varied probes from one source, or automated login attempts, in your logs."],
  ransom: ["Patch internet-facing systems, require multi-factor sign-in on remote access, and keep backups offline and tested.", "Mass file renames, deleted shadow copies, and new admin accounts."],
  supplier: ["List the suppliers that hold your data or have access, ask whether they were affected, and rotate any shared passwords or keys.", "Unusual use of supplier logins, API keys, or software updates."],
  ddos: ["Use a DDoS protection service and rate limits, and know your provider's emergency contact.", "A sudden traffic spike, or many requests from a few networks."],
  skim: ["Restrict third-party scripts on checkout pages with a Content Security Policy and integrity checks.", "Compare the scripts on your checkout page with a known good copy."],
  phish: ["Use sign-in methods that resist phishing, such as passkeys or security keys, and report suspicious email.", "New mailbox rules, and sign-ins from unusual places."],
  filing: ["Check whether you use the named company as a supplier, and read the notice for the data types and dates.", "Watch for fraud attempts using the data types listed in the notice."],
  breach: ["Collect only the data you need, encrypt what you keep, and limit who and what can read it. Turn on multi-factor sign-in everywhere.", "Unusual large downloads or exports, new access keys, and logins from places you don't expect."],
  malware: ["Keep systems patched, block unknown software from running, and filter email attachments and downloads.", "New programs that start on their own, connections to unfamiliar servers, and security tools being switched off."],
  outage: ["Know who to call at your provider, keep a tested backup route for critical services, and plan for a service being down.", "Compare your own logs with the provider's status page, and look for traffic floods or odd failures in the same period."],
  hacktivism: ["Put public sites behind a DDoS protection service, keep the content system patched, and watch for defacement.", "Sudden traffic spikes, changed web pages, and new admin accounts on public sites."],
  aisys: ["Treat AI platforms like any exposed service: limit access, protect keys and tokens, test for prompt injection, and log what agents do.", "Strange prompts or tool calls, unexpected data leaving the model, and abuse of API keys."],
  state: ["Segment critical systems from the internet, patch exposed devices first, and keep offline backups for the systems you cannot lose.", "Long, quiet intrusions: unusual remote logins, use of admin tools, and data leaving at odd hours."],
  attack: ["Keep systems patched, use multi-factor sign-in, back up offline, and practise your incident plan before you need it.", "Unexpected logins, security alerts that stop, new accounts, and unusual outbound traffic."]
};
var GUIDER = { breach: "Change passwords that may be exposed, turn on multi-factor sign-in, and watch bank and email accounts for odd activity. Ask the organisation what was taken.", ransom: "Disconnect affected machines, do not pay before getting advice, report it, and restore from clean backups.", malware: "Disconnect the device, run a full scan, change passwords from a clean device, and reinstall if unsure.", outage: "Check the provider's status page, use your backup route, and keep a record of times for any claim.", phish: "Do not click or reply, report the message, and change the password if you already did.", ddos: "Contact your DDoS or hosting provider, and keep logs of the traffic.", attack: "Report it to your security team or national CERT, keep logs, and follow your incident plan." };
function guide(ks, i) { var o = [], seen = {}; (ks || []).forEach(function (k) { if (GUIDE[k] && !seen[k]) { seen[k] = 1; o.push(GUIDE[k][i]); } }); return o.slice(0, 2).join(" "); }
var SECN = { "energy and utilities": "Energy and utilities", "financial services": "Financial services", "government and defense": "Government", "professional services": "Professional services", "retail and e-commerce": "Retail and e-commerce", "transportation": "Transportation and logistics" };
function canonKeys(o) { var n = {}; Object.keys(o || {}).forEach(function (k) { var c = SECN[k.toLowerCase().replace(/&/g, "and")] || k; n[c] = (n[c] || 0) + o[k]; }); return n; }
function canonRw(rw) { rw.sec90 = canonKeys(rw.sec90); Object.keys(rw.pc || {}).forEach(function (a) { rw.pc[a].sec = canonKeys(rw.pc[a].sec); }); }
var EMPTY_RW = { c7: {}, c30: {}, c90: {}, c180: {}, n7: 0, n30: 0, n90: 0, n180: 0, sec90: {}, grp90: {}, pc: {}, daily: [], empty: true };
function buildKX(tm) {
  NAME[9999] = "Country not stated";
  var R = [], RA = [], A = [], D = [], DM = {}, OPS = [], MN = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  var KL = { ransom: "Ransomware", supplier: "Supplier breach", ddos: "Denial of service", skim: "Web skimming", phish: "Phishing", ai: "AI-agent attack" };
  var CHIP = { Governments: "Government", "Security firms": "Security firm", News: "Press" };
  (tm.reports || []).forEach(function (r) {
    var cc = r.cc && r.cc[0] ? ISO[r.cc[0]] || 9999 : 9999, d = new Date(r.d), ds = isNaN(d) ? "" : d.getDate() + " " + MN[d.getMonth()] + " " + d.getFullYear();
    var rec = { id: r.id, cc: cc, org: r.t, ind: r.ind || "Other", date: ds, d2: ds, kinds: r.k || [], st: r.st, ai: r.ai ? ["ai", "The source says AI tools were used"] : null, scale: "", what: r.x || "", map: 1, rg: r.rg || "", g: r.g || "", outlets: 1 + (r.al || []).length, al: r.al || [], cves: r.c || [], tools: r.tl || [], acts: r.act || [], iso: r.d || "", kindsRaw: r.k || [], prev: guide(r.k, 0), det: guide(r.k, 1), how: "", tech: (r.k || []).filter(function (k) { return TECH[k]; }).map(function (k) { return TECH[k]; }), taken: "", dur: "", who: "", resp: "", claim: r.st[0] === "cl" ? "The headline calls this a claim. It has not been confirmed." : "", src: r.s, urls: [["Read it at " + r.s, r.u]], by: [r.by] };
    RA.push(rec); R.push(rec);
    if (r.ai) { D.push({ id: "d-" + r.id, t: r.t, who: r.s, d: ds, s: (r.x || "").slice(0, 180), chips: [CHIP[r.by] || "Press", cc !== 9999 ? NAME[cc] || "" : "Country not stated"].filter(Boolean), recId: r.id }); DM["d-" + r.id] = { cc: cc === 9999 ? 0 : cc, ind: rec.ind, by: [r.by === "News" ? "News" : r.by] }; }
  });
  var seen = {}, un = {}, ux = [[-150, 52], [-120, 70], [-20, 72], [40, 70], [100, 68], [165, 58], [-165, 12], [160, -12], [-40, -30], [75, -40], [-90, -45], [20, -50]];
  (tm.reports || []).forEach(function (r) {
    var o = r.ao ? ISO[r.ao] : 0, ds = String(r.d).slice(0, 10);
    (r.cc || []).forEach(function (c2) {
      var t = ISO[c2]; if (!t) return;
      var k0 = KL[(r.k || [])[0]] || "Intrusion";
      if (o && o !== t && (r.act || []).length) { var key = o + "|" + t + "|" + r.act[0]; if (!seen[key]) { seen[key] = 1; A.push({ id: "KX-" + r.id + "-" + t, f: o, t: t, type: k0 + ", attributed to " + r.act[0], att: "Not stated", st: r.st[0] === "cl" ? "cl" : "ok", conf: "The group's base is read from its MITRE ATT&CK description. The target comes from the report", first: ds, actor: r.act[0], why: "Not stated by the source", src: r.s, rec: r.id, ids: [r.id], kinds: r.k || [], by: [r.by] }); OPS.push([r.act[0], k0, r.ind || "Other", NAME[t] || "", r.st[0] === "cl" ? 1 : 0, r.s]); } }
      else if (!o && ((r.k || []).indexOf("ai") >= 0 || (r.k || []).indexOf("ransom") >= 0)) { var kk = t + "|" + ((r.k || []).indexOf("ai") >= 0 ? "ai" : "ransom"); var u = un[kk] || (un[kk] = { t: t, kind: kk.split("|")[1], n: 0, last: ds, rec: r.id, by: r.by, claim: 0, ind: r.ind, ids: [] }); u.ids.length < 6 && u.ids.push(r.id); u.n++; if (r.st[0] === "cl") u.claim++; if (ds > u.last) u.last = ds; }
    });
  });
  Object.keys(un).map(function (k) { return un[k]; }).sort(function (a, b) { return b.n - a.n; }).slice(0, 12).forEach(function (u, i) {
    A.push({ id: "KX-U" + i, u: 1, ux: ux[i % ux.length], t: u.t, type: KL[u.kind] + " (" + u.n + " report" + (u.n > 1 ? "s" : "") + ")", att: "Not stated", st: u.claim === u.n ? "cl" : "ok", conf: "Origin not reported", first: u.last, actor: "Not reported", why: "Not reported", src: u.n + " report" + (u.n > 1 ? "s" : "") + " on the map", rec: u.rec, ids: u.ids, kinds: [u.kind], by: [u.by] });
    OPS.push(["Not attributed", KL[u.kind], u.ind || "Other", NAME[u.t] || "", u.claim === u.n ? 1 : 0, "feeds"]);
  });
  return { R: R, RA: RA, A: A, D: D, DM: DM, OPS: OPS };
}
function fmt(n) { return Number(n).toLocaleString(); }
function sum(o) { var t = 0; Object.keys(o).forEach(function (k) { t += o[k]; }); return t; }
function top(o, n) { return Object.keys(o).sort(function (a, b) { return o[b] - o[a]; }).slice(0, n); }
function numByName(n) { var r = 0; Object.keys(NAME).forEach(function (k) { if (NAME[k] === n) r = +k; }); return r; }
function barRows(o, n, total, pf, sq) {
  var ks = top(o, n), m = o[ks[0]] || 1;
  return ks.map(function (k) { var wd = sq ? Math.sqrt(o[k] / m) * 100 : o[k] / m * 100, inner = "<span>" + esc(k) + '</span><span class="tr"><i style="width:' + wd + '%"></i></span><span>' + (total ? Math.round(o[k] / total * 100) + "%" : fmt(o[k])) + "</span>"; return pf ? '<button class="br2" data-pop="' + pk(function () { return pf(k, o[k]); }) + '">' + inner + "</button>" : '<div class="br2">' + inner + "</div>"; }).join("") || '<p class="ms">Nothing matches the filters.</p>';
}
function barRowsOld(o, n, total) { var ks = top(o, n), m = o[ks[0]] || 1; return ks.map(function (k) { return '<div class="br2"><span>' + esc(k) + '</span><span class="tr"><i style="width:' + (o[k] / m * 100) + '%"></i></span><span>' + (total ? Math.round(o[k] / total * 100) + "%" : fmt(o[k])) + "</span></div>"; }).join("") || '<p class="ms">Nothing matches the filters.</p>'; }
var NAME = { 36: "Australia", 840: "United States", 376: "Israel", 364: "Iran", 804: "Ukraine", 643: "Russia", 702: "Singapore", 196: "Cyprus", 156: "China", 408: "North Korea", 400: "Jordan", 414: "Kuwait", 276: "Germany", 826: "United Kingdom", 356: "India", 76: "Brazil", 392: "Japan", 642: "Romania", 112: "Belarus", 428: "Latvia", 440: "Lithuania", 608: "Philippines", 124: "Canada", 250: "France", 380: "Italy", 410: "South Korea" };
var LAYERS = [["all", "All reports"], ["ai", "AI-agent attacks"], ["ransom", "Ransomware"], ["supplier", "Supplier breaches"], ["ddos", "DDoS"], ["fraud", "Fraud, skimming and phishing"], ["filing", "Regulator filings"]];
var DATA = {}, cur = "map", layer = "all", selC = null, rec = null, indF = "All", flowSel = null, M = null, flowView = "flow";
var F = { map: { time: "90", by: "Everyone", st: "Confirmed and claimed", region: "World" }, war: { time: "all", by: "Everyone", st: "Confirmed and claimed", region: "World" } };
var EW = { country: "All", region: "World", ind: "All", tech: "All", app: "All", kind: "All" }, AF = { cc: "All", ind: "All", by: "All", q: "", n: 36 };
var NOW = new Date(), MON = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
var REG = { "World": null, "Asia-Pacific": [60, -50, 180, 60], "Middle East": [24, 10, 66, 44], "Europe": [-14, 34, 46, 72], "Americas": [-135, -56, -30, 70], "Africa": [-20, -36, 52, 38] };
function parseD(s) { s = String(s || ""); var y = /20\d\d/.exec(s), yr = y ? +y[0] : 2026, m = /(\d{1,2})\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/.exec(s), mo = /(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/.exec(s); if (m) return new Date(yr, MON[m[2]], +m[1]); if (mo) return new Date(yr, MON[mo[1]], 15); if (yr !== 2026) return new Date(yr, 0, 1); return null; }
function inTime(d, t) { if (t === "all") return true; var p = parseD(d); if (!p) return +t >= 90; return (NOW - p) / 864e5 <= +t; }
function okRec(r, f) { return inTime(r.date, f.time) && (f.by === "Everyone" || (r.by || []).indexOf(f.by) >= 0) && (f.st === "Confirmed only" ? r.st[0] !== "cl" : f.st === "Claims only" ? r.st[0] === "cl" : true); }
function okArc(a, f) { var by = a.by || (a.st === "cl" ? ["Hacktivist claims"] : a.u ? ["Governments"] : ["Security firms"]); return inTime(a.first, f.time) && (f.by === "Everyone" || by.indexOf(f.by) >= 0) && (f.st === "Confirmed only" ? a.st !== "cl" : f.st === "Claims only" ? a.st === "cl" : true); }
function fcur() { return F[cur === "war" ? "war" : "map"]; }
function visRecs() { var f = fcur(); return K.R.filter(function (r) { return inLayer(r.kinds) && okRec(r, f); }); }
function recById(id) { return K.RA.filter(function (r) { return r.id === id; })[0]; }
function inL(id, kinds) { if (id === "all") return (kinds || []).indexOf("filing") < 0; if (id === "fraud") return (kinds || []).some(function (k) { return k === "skim" || k === "phish"; }); return (kinds || []).indexOf(id) >= 0; }
function inLayer(kinds) { return inL(layer, kinds); }
function rwKey(f) { return f.time === "30" ? "c30" : f.time === "90" ? "c90" : f.time === "all" ? "c180" : "c7"; }
function rwLabel(f) { return f.time === "30" ? "last 30 days" : f.time === "90" ? "last 90 days" : f.time === "all" ? "last 6 months" : "last 7 days"; }
function rwCounts() { var src = DATA.rw[rwKey(fcur())], o = {}; Object.keys(src).forEach(function (a) { var n = ISO[a]; if (n) o[n] = src[a]; }); return o; }
function ddosWin(f) { return f.time === "30" ? "28d" : f.time === "90" ? "12w" : f.time === "all" ? "24w" : "7d"; }
function ddosLabel(f) { return { "7d": "last 7 days", "28d": "last 28 days", "12w": "last 12 weeks", "24w": "last 24 weeks" }[ddosWin(f)]; }
function hasRadar() { return !!(DATA.ddos && DATA.ddos.w && DATA.ddos.w["28d"]); }
function ddosCounts() { var o = {}, w = (DATA.ddos && DATA.ddos.w && DATA.ddos.w[ddosWin(fcur())]) || {}; Object.keys(w).forEach(function (a) { var n = ISO[a]; if (n) o[n] = Math.round((w[a].l7 + w[a].l3) / 2 * 10) / 10; }); return o; }
function feoCounts() { var o = {}; DATA.feo.forEach(function (x) { var n = ISO[x.country]; if (n) o[n] = (o[n] || 0) + 1; }); return o; }
function layerTotal(id) { if (id === "ransom") return sum(rwCounts()); if (id === "ddos" && hasRadar()) return Object.keys(ddosCounts()).length; if (id === "mal") return DATA.feo.length; var f = fcur(); return K.RA.filter(function (r) { return inL(id, r.kinds) && okRec(r, f); }).length; }
function layerCounts() {
  if (layer === "ransom") return rwCounts(); if (layer === "mal") return feoCounts(); if (layer === "ddos" && hasRadar()) return ddosCounts();
  var c = {}, f = fcur(); visRecs().forEach(function (r) { c[r.cc] = (c[r.cc] || 0) + 1; });
  if (DATA.au.length && layer === "all" && c[36] && f.by === "Everyone" && f.st === "Confirmed and claimed" && (f.time === "30" || f.time === "90" || f.time === "all")) c[36] = 176;
  return c;
}
function dstr(d) { return /^(\d{1,2} )?[A-Z][a-z]{2}$/.test(String(d)) ? d + " 2026" : d; }
function missing(v) { return !v || /^Not (reported|disclosed|published|stated)\.?$/i.test(String(v).trim()); }

/* attacker chip: a small status card that floats along its line. Used wherever the source of an attack is not reported */
function rr(ctx, x, y, w, h, r) { ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r); ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath(); }
function attacker(ctx, x, y, now, i, big) {
  var t = RM ? 0 : now, bob = RM ? 0 : Math.sin(t / 750 + i * 1.7) * 2.5, pulse = RM ? 0.6 : 0.5 + 0.5 * Math.sin(t / 520 + i), s0 = big ? 1.2 : 1, blink = !RM && ((t + i * 900) % 3200) < 140, lx = RM ? 0 : Math.sin(t / 900 + i) * 0.9;
  ctx.save(); ctx.translate(x, y + bob); ctx.scale(s0, s0);
  ctx.strokeStyle = "rgba(255,98,74," + (0.5 * (1 - pulse)).toFixed(2) + ")"; ctx.lineWidth = 1.4; ctx.beginPath(); ctx.arc(0, 0, 17 + pulse * 9, 0, 7); ctx.stroke();
  rr(ctx, -15, -15, 30, 30, 9); ctx.fillStyle = "#150709"; ctx.fill();
  ctx.lineWidth = 1.6; ctx.strokeStyle = "rgba(255,98,74," + (0.6 + 0.4 * pulse).toFixed(2) + ")"; ctx.stroke();
  rr(ctx, -10.5, -10.5, 21, 21, 6); ctx.fillStyle = "#ff5a3c"; ctx.fill();
  ctx.fillStyle = "#150709"; ctx.beginPath(); ctx.moveTo(-5.8, 6.5); ctx.lineTo(-5.8, -1); ctx.arc(0, -1, 5.8, Math.PI, 0); ctx.lineTo(5.8, 6.5); ctx.lineTo(2.9, 4.4); ctx.lineTo(0, 6.5); ctx.lineTo(-2.9, 4.4); ctx.closePath(); ctx.fill();
  ctx.fillStyle = "#fff"; ctx.beginPath(); ctx.ellipse(-2.4 + lx * 0.5, -1, 1.5, blink ? 0.2 : 1.8, 0, 0, 7); ctx.ellipse(2.4 + lx * 0.5, -1, 1.5, blink ? 0.2 : 1.8, 0, 0, 7); ctx.fill();
  ctx.restore();
}
var IMP_SVG = '<g><circle r="17" fill="none" stroke="#ff6a4a" stroke-opacity=".5"><animate attributeName="r" values="17;27;17" dur="2.4s" repeatCount="indefinite"/><animate attributeName="stroke-opacity" values=".5;0;.5" dur="2.4s" repeatCount="indefinite"/></circle><rect x="-15" y="-15" width="30" height="30" rx="9" fill="#150709" stroke="#ff6a4a" stroke-width="1.6"/><rect x="-10.5" y="-10.5" width="21" height="21" rx="6" fill="#ff5a3c"/><path d="M-5.8 6.5 V-1 A5.8 5.8 0 0 1 5.8 -1 V6.5 L2.9 4.4 L0 6.5 L-2.9 4.4Z" fill="#150709"/><circle cx="-2.4" cy="-1" r="1.6" fill="#fff"/><circle cx="2.4" cy="-1" r="1.6" fill="#fff"/></g>';

/* ---------- map engine ---------- */
function Map2(canvas, o) {
  var self = this; this.c = canvas; this.o = o; this.ctx = canvas.getContext("2d"); this.k = 1; this.tx = 0; this.ty = 0; this.sel = o.sel || 0; this.hov = 0; this.t0 = performance.now(); this.alive = true; this.arcSel = null;
  this.resize(); this.fit(); var drag = null;
  canvas.addEventListener("mousedown", function (ev) { drag = { x: ev.clientX, y: ev.clientY, tx: self.tx, ty: self.ty, m: false }; canvas.classList.add("drag"); });
  this.up = function (ev) { if (drag && !drag.m) { var a = self.hitArc(ev), dt = a ? 0 : self.hitDot(ev); if (a) { if (self.o.onArc) self.o.onArc(a); } else if (dt) { if (self.o.onSelect) self.o.onSelect(dt); } else { var h = self.hit(ev); if (h && self.o.onSelect) self.o.onSelect(h); } } drag = null; canvas.classList.remove("drag"); };
  window.addEventListener("mouseup", this.up);
  canvas.addEventListener("mousemove", function (ev) {
    var rr0 = canvas.getBoundingClientRect(); self.mx = ev.clientX - rr0.left; self.my = ev.clientY - rr0.top; if (RM) self.draw();
    if (drag) { var dx = ev.clientX - drag.x, dy = ev.clientY - drag.y; if (Math.abs(dx) + Math.abs(dy) > 4) drag.m = true; if (drag.m) { self.tx = drag.tx + dx; self.ty = drag.ty + dy; self.draw(); } return; }
    var tip = $("#tip"), ha = self.hitArc(ev), hd = ha ? 0 : self.hitDot(ev); canvas.style.cursor = ha || hd ? "pointer" : "grab";
    tip.style.left = ev.clientX + 14 + "px"; tip.style.top = ev.clientY + 14 + "px"; self.arcHov = ha;
    if (ha) { tip.hidden = false; tip.innerHTML = "<b>" + esc(ha.id) + " " + esc(ha.type) + "</b><br><span style='color:var(--dim)'>" + (ha.u ? "Source not reported. Target: " + esc(NAME[ha.t]) : esc(NAME[ha.f]) + " to " + esc(NAME[ha.t])) + (ha.st === "cl" ? ". A claim" : "") + ". Click for details</span>"; return; }
    var h = hd || self.hit(ev); if (h !== self.hov) { self.hov = h; self.draw(); }
    if (h) { var n = (self.o.counts || {})[h]; tip.hidden = false; tip.innerHTML = "<b>" + esc(NAME[h] || self.names[h] || "") + "</b>" + (self.o.counts ? "<br><span style='color:var(--dim)'>" + (n ? n.toLocaleString() + " " + (self.o.unit || "reports") : "Nothing for this layer") + "</span>" : ""); } else tip.hidden = true;
  });
  canvas.addEventListener("mouseleave", function () { self.mx = null; if (RM) self.draw(); $("#tip").hidden = true; if (self.hov) { self.hov = 0; self.draw(); } });
  canvas.addEventListener("wheel", function (ev) { if (!(ev.ctrlKey || ev.metaKey)) return; ev.preventDefault(); var r = canvas.getBoundingClientRect(); self.zoomAt(ev.clientX - r.left, ev.clientY - r.top, ev.deltaY < 0 ? 1.25 : 0.8); }, { passive: false });
  this.ro = new ResizeObserver(function () { self.resize(); self.fit(); if (self.focusB) self.focus(self.focusB); else self.draw(); }); this.ro.observe(canvas);
  if (!RM) (function loop(ts) { if (!self.alive) return; if (!document.hidden && (!self.lf || ts - self.lf > 30)) { self.lf = ts; self.draw(); } requestAnimationFrame(loop); })(0); else this.draw();
}
Map2.prototype.resize = function () { var r = this.c.getBoundingClientRect(); this.W = r.width; this.H = r.height; this.c.width = r.width * DPR; this.c.height = r.height * DPR; this._sig = null; };
Map2.prototype.fit = function () { var w = XMAX * 2, h = YBOT - YTOP; this.base = Math.min((this.W - 30) / w, (this.H - 20) / h); this.k = 1; this.tx = this.W / 2; this.ty = this.H / 2 - (YTOP + YBOT) / 2 * this.base; };
Map2.prototype.zoomAt = function (mx, my, f) { var nk = Math.max(1, Math.min(14, this.k * f)); f = nk / this.k; this.tx = mx - (mx - this.tx) * f; this.ty = my - (my - this.ty) * f; this.k = nk; this.draw(); };
Map2.prototype.focus = function (b) {
  this.focusB = b;
  if (!b) { this.fit(); this.draw(); return; }
  var p0 = proj(b[0], b[3]), p1 = proj(b[2], b[1]), w = p1[0] - p0[0], h = p1[1] - p0[1], k = Math.max(1, Math.min(14, Math.min((this.W - 60) / (w * this.base), (this.H - 60) / (h * this.base)))), s = this.base * k;
  this.k = k; this.tx = this.W / 2 - (p0[0] + p1[0]) / 2 * s; this.ty = this.H / 2 - (p0[1] + p1[1]) / 2 * s; this.draw();
};
Map2.prototype.xy = function (lon, lat) { var p = proj(lon, lat), s = this.base * this.k; return [this.tx + p[0] * s, this.ty + p[1] * s]; };
Map2.prototype.hit = function (ev) { var r = this.c.getBoundingClientRect(), x = (ev.clientX - r.left) * DPR, y = (ev.clientY - r.top) * DPR, s = this.base * this.k * DPR, ctx = this.ctx; ctx.save(); ctx.setTransform(s, 0, 0, s, this.tx * DPR, this.ty * DPR); var id = 0; for (var i = 0; i < GEO.length; i++) { var g = GEO[i]; if (g.id === 10) continue; if (ctx.isPointInPath(g.path, x, y)) { id = g.id; break; } } ctx.restore(); return id; };
Map2.prototype.org = function (a) { return a.u ? a.ux : CT[a.f]; };
Map2.prototype.hitArc = function (ev) {
  var arcs = this.o.arcs; if (!arcs) return null; var r = this.c.getBoundingClientRect(), x = ev.clientX - r.left, y = ev.clientY - r.top, best = null, bd = 9;
  arcs.forEach(function (a) { if (!a._h) return; var p = a._h[0], q = a._h[1], cx = a._h[2], cy = a._h[3]; if (a.u && Math.abs(x - p[0]) < 20 && Math.abs(y - p[1]) < 20) { best = a; bd = 0; return; } for (var i = 0; i <= 28; i++) { var t = i / 28, bx = (1 - t) * (1 - t) * p[0] + 2 * (1 - t) * t * cx + t * t * q[0], by = (1 - t) * (1 - t) * p[1] + 2 * (1 - t) * t * cy + t * t * q[1], d = Math.hypot(bx - x, by - y); if (d < bd) { bd = d; best = a; } } }); return best;
};
Map2.prototype.hitDot = function (ev) { var d = this.o.dots; if (!d) return 0; var r = this.c.getBoundingClientRect(), x = ev.clientX - r.left, y = ev.clientY - r.top, self = this, hit = 0; d.forEach(function (id) { var pt = CT[id]; if (!pt) return; var p = self.xy(pt[0], pt[1]); if (Math.hypot(p[0] - x, p[1] - y) < 13) hit = +id; }); return hit; };
var DP = null, LAND = null;
function dotPat(ctx) { if (!DP) { var c = document.createElement("canvas"); c.width = c.height = 7; var x = c.getContext("2d"); x.fillStyle = "rgba(255,96,108,.34)"; x.beginPath(); x.arc(3.5, 3.5, 0.95, 0, 7); x.fill(); DP = ctx.createPattern(c, "repeat"); } return DP; }
Map2.prototype.paintStatic = function (s, counts, lmax) {
  var o = this.o, k = this.k; if (!this._off) this._off = document.createElement("canvas");
  if (this._off.width !== this.c.width || this._off.height !== this.c.height) { this._off.width = this.c.width; this._off.height = this.c.height; }
  var ctx = this._off.getContext("2d");
  ctx.setTransform(DPR, 0, 0, DPR, 0, 0); ctx.clearRect(0, 0, this.W, this.H);
  ctx.save(); ctx.setTransform(s * DPR, 0, 0, s * DPR, this.tx * DPR, this.ty * DPR); ctx.fillStyle = "rgba(14,5,9,.7)"; ctx.fill(OUTLINE); ctx.lineWidth = 1 / s; ctx.strokeStyle = "rgba(255,46,63,.07)"; ctx.stroke(GRAT); ctx.save(); ctx.clip(OUTLINE);
  for (var i = 0; i < GEO.length; i++) {
    var g = GEO[i]; if (g.id === 10) continue; var c = counts[g.id] || 0, t = c ? Math.log(1 + c) / lmax : 0, isSel = g.id === this.sel, isHov = g.id === this.hov;
    var base = o.counts ? "#1b0b11" : "#2a121a"; ctx.fillStyle = isSel ? "rgba(255,46,63,.55)" : c ? "rgba(255,46,63," + (0.14 + 0.62 * t).toFixed(3) + ")" : isHov ? "#34171f" : base;
    if (isHov && c) ctx.fillStyle = "rgba(255,46,63," + (0.25 + 0.62 * t).toFixed(3) + ")";
    ctx.fill(g.path); ctx.lineWidth = (isSel ? 1.8 : 0.6) / s; ctx.strokeStyle = isSel ? "#ff6b78" : isHov ? "#8a3a48" : o.counts ? "#7a3442" : "#8a3a4a";
    if (isSel) { ctx.shadowColor = "#ff2e3f"; ctx.shadowBlur = 14; } ctx.stroke(g.path); ctx.shadowBlur = 0;
  }
  if (!LAND) { LAND = new Path2D(); GEO.forEach(function (g) { if (g.id !== 10) LAND.addPath(g.path); }); }
  var dp = dotPat(ctx); try { dp.setTransform(new DOMMatrix([1 / s, 0, 0, 1 / s, 0, 0])); } catch (e) { } ctx.fillStyle = dp; ctx.fill(LAND);
  ctx.restore(); ctx.restore();
};
Map2.prototype.draw = function () {
  var ctx = this.ctx, o = this.o, s = this.base * this.k, now = performance.now() - this.t0, k = this.k, counts = o.counts || {}, mx = 1, sc = this;
  Object.keys(counts).forEach(function (id) { mx = Math.max(mx, counts[id]); }); var lmax = Math.log(1 + mx);
  var sig = [s.toFixed(4), this.tx.toFixed(1), this.ty.toFixed(1), this.W, this.H, this.sel, this.hov, o.counts ? 1 : 0, Object.keys(counts).length, Object.keys(counts).reduce(function (q, id) { return q + counts[id]; }, 0)].join("|");
  if (sig !== this._sig || !this._off) { this._sig = sig; this.paintStatic(s, counts, lmax); }
  ctx.setTransform(1, 0, 0, 1, 0, 0); ctx.clearRect(0, 0, this.c.width, this.c.height); ctx.drawImage(this._off, 0, 0); ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
  this.hud(ctx, now, s);
  (o.arcs || []).forEach(function (a, i) {
    var f = sc.org(a), p = sc.xy(f[0], f[1]), q = sc.xy(CT[a.t][0], CT[a.t][1]), mx2 = (p[0] + q[0]) / 2, my2 = (p[1] + q[1]) / 2, dx = q[0] - p[0], dy = q[1] - p[1], d = Math.hypot(dx, dy), cx = mx2 - dy * 0.28, cy = my2 + dx * 0.28 - d * 0.1, on = a === sc.arcSel || a === sc.arcHov, dim = sc.arcSel && !on;
    var col = a.u ? "#e9d8dc" : a.st === "cl" ? "#ffb347" : "#ff2e3f";
    ctx.save(); ctx.lineWidth = on ? 3.2 : 1.6; ctx.strokeStyle = col; ctx.globalAlpha = dim ? 0.22 : a.u ? 0.75 : 0.95; ctx.setLineDash(a.u ? [2, 5] : a.st === "cl" ? [7, 5] : []); ctx.lineDashOffset = -now / 40; ctx.shadowColor = col; ctx.shadowBlur = on ? 9 : 0;
    ctx.beginPath(); ctx.moveTo(p[0], p[1]); ctx.quadraticCurveTo(cx, cy, q[0], q[1]); ctx.stroke(); ctx.setLineDash([]);
    var tt = RM ? 1 : ((now / 2600 + i * 0.23) % 1), bx = (1 - tt) * (1 - tt) * p[0] + 2 * (1 - tt) * tt * cx + tt * tt * q[0], by = (1 - tt) * (1 - tt) * p[1] + 2 * (1 - tt) * tt * cy + tt * tt * q[1];
    ctx.fillStyle = "#fff"; ctx.beginPath(); ctx.arc(bx, by, 2.6, 0, 7); ctx.fill();
    var ang = Math.atan2(q[1] - cy, q[0] - cx); ctx.shadowBlur = 0; ctx.fillStyle = col; ctx.beginPath(); ctx.moveTo(q[0], q[1]); ctx.lineTo(q[0] - 9 * Math.cos(ang - 0.4), q[1] - 9 * Math.sin(ang - 0.4)); ctx.lineTo(q[0] - 9 * Math.cos(ang + 0.4), q[1] - 9 * Math.sin(ang + 0.4)); ctx.fill();
    if (a.u) { ctx.globalAlpha = dim ? 0.3 : 1; attacker(ctx, p[0], p[1], now, i, on); }
    a._h = [p, q, cx, cy]; ctx.restore();
  });
  (o.dots || []).forEach(function (id) { var pt = CT[id]; if (!pt) return; var p = sc.xy(pt[0], pt[1]), ph = RM ? 0.5 : ((now / 1800 + id % 7 * 0.13) % 1); ctx.save(); ctx.strokeStyle = "rgba(255,46,63," + (1 - ph).toFixed(2) + ")"; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(p[0], p[1], 4 + ph * 20, 0, 7); ctx.stroke(); ctx.fillStyle = "#ff2e3f"; ctx.beginPath(); ctx.arc(p[0], p[1], 3.2, 0, 7); ctx.fill(); ctx.restore(); });
  ctx.save(); ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.font = "700 " + Math.round(11 + k * 0.7) + "px 'Barlow Condensed',sans-serif"; try { ctx.letterSpacing = "1.5px"; } catch (e) { }
  var ids = Object.keys(counts).map(Number).sort(function (a, b) { return counts[b] - counts[a]; }).slice(0, k < 1.6 ? 8 : k < 3 ? 20 : 40);
  (o.arcs || []).forEach(function (a) { [a.f, a.t].forEach(function (x) { if (x && ids.indexOf(x) < 0) ids.push(x); }); });
  ids.forEach(function (id) { if (!CT[id]) return; var p = sc.xy(CT[id][0], CT[id][1]); ctx.fillStyle = "rgba(243,233,236,.78)"; ctx.shadowColor = "#000"; ctx.shadowBlur = 4; ctx.fillText((NAME[id] || "").toUpperCase(), p[0], p[1] + (o.dots ? 17 : 0)); });
  ctx.restore();
};
Map2.prototype.hud = function (ctx, now, s) {
  var W = this.W, H = this.H, yb = this.xy(0, -58)[1], yt = this.xy(0, 84)[1];
  ctx.save(); ctx.font = "10px 'JetBrains Mono',ui-monospace,Menlo,monospace"; ctx.fillStyle = "rgba(255,130,140,.5)"; ctx.textBaseline = "alphabetic"; ctx.textAlign = "center";
  for (var lo = -150; lo <= 150; lo += 30) { var px = this.xy(lo, 0)[0]; if (px > 10 && px < W - 10) { ctx.fillText(Math.abs(lo) + "\u00b0" + (lo < 0 ? "W" : lo > 0 ? "E" : ""), px, Math.min(H - 4, yb + 14)); ctx.fillRect(px, yb - 4, 1, 8); } }
  ctx.textAlign = "left"; for (var la = -30; la <= 60; la += 30) { var py = this.xy(0, la)[1], px0 = this.xy(-180, 0)[0]; if (py > 10 && py < H - 10) { ctx.fillText(Math.abs(la) + "\u00b0" + (la < 0 ? "S" : la > 0 ? "N" : ""), Math.max(2, px0 + 6), py - 3); } }
  if (!RM) { var sx = ((now / 12000) % 1) * (W + 260) - 130, gr = ctx.createLinearGradient(sx - 130, 0, sx, 0); gr.addColorStop(0, "rgba(255,46,63,0)"); gr.addColorStop(1, "rgba(255,70,85,.12)"); ctx.fillStyle = gr; ctx.fillRect(sx - 130, Math.max(0, yt), 130, Math.min(H, yb) - Math.max(0, yt)); ctx.fillStyle = "rgba(255,130,140,.45)"; ctx.fillRect(sx, Math.max(0, yt), 1, Math.min(H, yb) - Math.max(0, yt)); }
  if (this.mx != null) {
    var mx = this.mx, my = this.my, lon = (mx - this.tx) / s * 180 / Math.PI, Y = (my - this.ty) / s, lat = (Math.atan(Math.exp(-Y / 1.25)) - Math.PI / 4) / 0.4 * 180 / Math.PI;
    if (lon >= -180 && lon <= 180 && lat <= 84 && lat >= -58) {
      ctx.strokeStyle = "rgba(255,130,140,.35)"; ctx.lineWidth = 1; ctx.setLineDash([3, 5]); ctx.beginPath(); ctx.moveTo(mx, Math.max(0, yt)); ctx.lineTo(mx, Math.min(H, yb)); ctx.moveTo(this.xy(-180, 0)[0], my); ctx.lineTo(this.xy(180, 0)[0], my); ctx.stroke(); ctx.setLineDash([]);
      var tx = "LAT " + lat.toFixed(2) + "  LON " + lon.toFixed(2), tw = ctx.measureText(tx).width + 14, bx = Math.min(mx + 14, W - tw - 6), by = Math.max(6, my - 30);
      ctx.fillStyle = "rgba(10,4,7,.88)"; rr(ctx, bx, by, tw, 20, 4); ctx.fill(); ctx.strokeStyle = "rgba(255,98,74,.5)"; ctx.stroke(); ctx.fillStyle = "#ffb3ba"; ctx.textAlign = "left"; ctx.fillText(tx, bx + 7, by + 14);
    }
  }
  ctx.textAlign = "right"; ctx.fillStyle = "rgba(255,130,140,.4)"; ctx.fillText("MILLER PROJECTION . GRID 30\u00b0", W - 12, H - 8);
  ctx.restore();
};
Map2.prototype.destroy = function () { this.alive = false; this.ro.disconnect(); window.removeEventListener("mouseup", this.up); };

/* ---------- record: everything in one block ---------- */
function chips(r) { return '<span class="c ' + r.st[0] + '">' + esc(r.st[1]) + "</span>" + (r.outlets >= 3 ? '<span class="c ok">&#10003; Reported by ' + r.outlets + " outlets</span>" : "") + (r.ai ? '<span class="c ai">' + esc(r.ai[1]) + "</span>" : ""); }
function sec(label, body, cls) { return body ? '<div class="sx ' + (cls || "") + '"><i>' + label + "</i><p>" + body + "</p></div>" : ""; }
function tl(k, v, c) { return '<div class="ln"><i>' + k + '</i><span class="' + (c || "") + '">' + v + "</span></div>"; }
function tlHtml(r) { return r.tline ? '<div class="sx"><i>Timeline</i><ol class="tlv">' + r.tline.map(function (e) { return "<li><b>" + esc(e[0]) + "</b><span>" + esc(e[1]) + "</span></li>"; }).join("") + "</ol></div>" : ""; }
function newsLink(q, label) { return '<a href="https://news.google.com/search?q=' + encodeURIComponent(q) + '" target="_blank" rel="noopener noreferrer">' + (label || "Search the news for this") + "</a>"; }
function aLink(u, label) { return /^https?:\/\//.test(u) ? '<a href="' + esc(u) + '" target="_blank" rel="noopener noreferrer">' + esc(label) + "</a>" : ""; }
function srcLinks(r) { var us = (r.urls || []).map(function (u) { return aLink(u[1], u[0]); }); us.push(newsLink(r.org + " cyber attack 2026")); return '<div class="sx srcl"><i>Check it yourself</i><ul class="l">' + us.map(function (x) { return "<li>" + x + "</li>"; }).join("") + "</ul>" + ((r.urls || []).length ? "" : '<p class="ms">No direct link is saved for this report yet. The live version stores the link to every source.</p>') + "</div>"; }
function techLink(t) { var m = /^T(\d+)(?:\.(\d+))?$/.exec(t[1] || ""); return m ? aLink("https://attack.mitre.org/techniques/T" + m[1] + (m[2] ? "/" + m[2] : "") + "/", t[1] + " on MITRE ATT&CK") : ""; }
var BYW = { Governments: "an official government or agency source", "Security firms": "a security company", News: "a news outlet", "Gang leak sites": "a criminal group's own site", "Hacktivist claims": "a hacktivist claim" };
function mapExtra(r) {
  var resp = ''; (r.kindsRaw || []).forEach(function (k) { if (!resp && GUIDER[k]) resp = GUIDER[k]; });
  var h = "", ago = r.iso ? Math.max(0, Math.round((Date.now() - new Date(r.iso)) / 864e5)) : null;
  h += sec("Reported by", esc(r.src) + ", " + esc(BYW[(r.by || [])[0]] || "a news outlet") + (ago !== null ? ". Published " + (ago === 0 ? "today" : ago + " day" + (ago > 1 ? "s" : "") + " ago") + "." : "."));
  if ((r.al || []).length) h += sec("Also reported by", esc(r.al.join(", ")));
  var m = [];
  (r.cves || []).forEach(function (c) { m.push("<li>" + aLink("https://nvd.nist.gov/vuln/detail/" + c, c) + " (flaw named in the report)</li>"); });
  (r.acts || []).forEach(function (a) { m.push("<li>" + esc(a) + " (group named in the report)</li>"); });
  (r.tools || []).forEach(function (t) { m.push("<li>" + esc(t) + " (AI attack tool named in the report)</li>"); });
  (r.tech || []).forEach(function (t) { var l = techLink(t); if (l) m.push("<li>" + l + "</li>"); });
  if (m.length) h += '<div class="sx"><i>Named in the report</i><ul class="l">' + m.join("") + "</ul></div>";
  var rel = K.RA.filter(function (o) { return o.id !== r.id && o.cc === r.cc && r.cc !== 9999 && o.kinds.some(function (k) { return r.kindsRaw.indexOf(k) >= 0; }); }).slice(0, 4);
  if (rel.length) h += '<div class="sx"><i>Other recent reports, same country and kind</i><div class="cgrid">' + recList(rel) + "</div></div>";
  if (resp) h += sec("If you are affected", esc(resp));
  if (r.prev || r.det) h += '<p class="ms">The prevent and detect steps are general advice for this kind of attack. They are not taken from this incident.</p>';
  return h;
}
function recHtml(r, back) {
  var miss = []; [["how", "how they got in"], ["taken", "what was taken"], ["who", "who found it"], ["resp", "what they did"], ["dur", "how long"]].forEach(function (f) { if (missing(r[f[0]])) miss.push(f[1]); });
  var tech = (r.tech || []).map(function (t) { return '<span class="tq">' + esc(t[0]) + (t[1] ? " <b>" + esc(t[1]) + "</b>" : "") + "</span>"; }).join("");
  return (back ? '<button class="bk" data-back="1">&larr; ' + esc(back) + "</button>" : "") + '<h3 class="rt">' + esc(r.org) + "</h3><div>" + chips(r) + "</div>" +
    '<div class="gl"><div><i>Industry</i><b>' + esc(r.ind) + "</b></div>" + (r.map ? '<div><i>Country</i><b>' + esc(NAME[r.cc] || (r.rg ? "Region: " + r.rg : "Not stated")) + (r.g === "a" ? ' <small class="mut">read from the article</small>' : "") + "</b></div>" : "") + '<div><i>When</i><b>' + esc(r.d2 || dstr(r.date)) + "</b></div>" + (r.scale ? '<div class="w2"><i>Scale</i><b>' + esc(r.scale) + "</b></div>" : "") + "</div>" +
    (tech ? '<div class="sx"><i>Technique</i><p>' + tech + "</p></div>" : "") +
    sec("What happened", r.what ? esc(r.what) : (r.map ? '<span class="mut">The feed gave no summary for this report. The headline above is what was reported.</span>' : "")) + tlHtml(r) + (missing(r.how) ? "" : sec("How they got in", esc(r.how))) + (missing(r.taken) ? "" : sec("What was taken", esc(r.taken))) + (missing(r.dur) ? "" : sec("How long", esc(r.dur))) + (missing(r.who) ? "" : sec("Found by", esc(r.who))) + (missing(r.resp) ? "" : sec("What they did", esc(r.resp))) +
    (r.claim ? '<div class="clm"><b>Claim, not verified</b>' + esc(r.claim) + "</div>" : "") +
    (r.ioc ? sec("Indicators", '<span class="mono2">' + esc(r.ioc) + "</span>") : "") + (r.prev ? sec("How to prevent", esc(r.prev)) : "") + (r.det ? sec("How to detect", esc(r.det)) : "") +
    (miss.length && !r.map ? '<p class="ms">Not yet reported: ' + miss.join(", ") + ".</p>" : "") + (r.map ? mapExtra(r) : "") + sec("Sources", '<span class="mut">' + esc(r.src) + "</span>") + srcLinks(r);
}
function arcHtml(a, back) { back = null;
  var f = a.u ? "Origin not reported" : NAME[a.f] + " (" + a.actor + ")";
  var h = (back ? '<button class="bk" data-back="1">&larr; ' + esc(back) + "</button>" : "") + '<h3 class="rt">' + esc(a.type) + '</h3><div><span class="c ' + a.st + '">' + (a.st === "cl" ? "Claim, not confirmed" : "Reported") + "</span>" + (a.u ? '<span class="c na">Origin not reported</span>' : "") + '<span class="c na">' + esc(a.id) + '</span></div><div class="term">' + tl("source", esc(f), "hot") + tl("target", esc(NAME[a.t]), "hot") + tl("actor", esc(a.actor)) + tl("attck", esc(a.att)) + tl("confidence", esc(a.conf)) + tl("first seen", esc(a.first)) + tl("why", esc(a.why)) + tl("report", esc(a.src)) + "</div>";
  h += '<div class="sx srcl"><i>Check it yourself</i><ul class="l"><li>' + newsLink(a.type + " " + (NAME[a.t] || "") + " cyber attack") + "</li></ul></div>"; var rs = (a.ids || []).map(recById).filter(Boolean);
  if (rs.length) { var m0 = rs[0]; h += sec(rs.length > 1 ? "Reports behind this line" : "The report", rs.length > 1 ? "" : "<b>" + esc(m0.org) + "</b><br>" + esc(m0.what || "No summary in the feed.") + '<br><span class="mut">' + esc(m0.src) + " . " + esc(m0.d2 || m0.date) + " . " + esc(m0.ind) + "</span>"); if (rs.length > 1) h += '<div class="cgrid">' + recList(rs) + "</div>"; }
  if (a.rec && rs.length < 2) h += '<div class="tags" style="margin-top:10px"><button class="pill" data-rec="' + esc(a.rec) + '" style="cursor:pointer;color:var(--ink)">Open the full report</button></div>';
  return h;
}

/* ---------- popups ---------- */
var POP = {}, popN = 0, HIST = [], AUF = { st: "All", sec: "All" }, CHV = null;
function pk(fn) { var k = "p" + (++popN); POP[k] = fn; return k; }
function openPop(html, push) { var d = $("#dlg"), b = $("#dlgbody"); if (d.open && push) HIST.push(b.innerHTML); else if (!d.open) HIST = []; b.innerHTML = (HIST.length ? '<button class="bk" data-pback="1">&larr; Back</button>' : "") + html; if (!d.open) d.showModal(); d.scrollTop = 0; }
function execRecs(rs) {
  var n = rs.length; if (!n) return '<p class="ms">No reports in this view.</p>';
  var cs = {}, is = {}, ok = 0, cl = 0, ex = 0, srcs = {};
  rs.forEach(function (r) { cs[NAME[r.cc]] = (cs[NAME[r.cc]] || 0) + 1; is[r.ind] = (is[r.ind] || 0) + 1; if (r.st[0] === "ok") ok++; else if (r.st[0] === "cl") cl++; else ex++; String(r.src || "").split(/,\s*/).forEach(function (x) { if (x) srcs[x] = (srcs[x] || 0) + 1; }); });
  function lst(o, k) { return top(o, k).map(function (x) { return x + " (" + o[x] + ")"; }).join(", "); }
  return '<p class="sum"><b>' + n + " report" + (n > 1 ? "s" : "") + ".</b> Countries: " + esc(lst(cs, 3)) + ". Industries: " + esc(lst(is, 3)) + ". " + ok + " confirmed by the victim or an agency, " + cl + " claims not confirmed, " + ex + ' still under investigation or disputed.</p><div class="mini2" style="margin-top:0">Sources named</div><p class="ms">' + top(srcs, 8).map(esc).join(" . ") + "</p>";
}
function recsPop(title, sub, rs, extra) { return '<h3 class="rt">' + esc(title) + "</h3>" + (sub ? '<p class="ms" style="margin-top:0">' + sub + "</p>" : "") + execRecs(rs) + (extra || "") + (rs.length ? '<div class="mini2">Reports</div><div class="cgrid">' + recList(rs) + "</div>" : ""); }
function auStat(i) { return i.status === "?" ? "Not clear" : i.status; }
function auPopHtml() {
  var all = DATA.au.filter(function (i) { return i.month === 12; }), st = {}, sc = {}, ty = {}, yo = 0, bz = 0;
  all.forEach(function (i) { st[auStat(i)] = (st[auStat(i)] || 0) + 1; sc[i.sec] = (sc[i.sec] || 0) + 1; var g = groupOf(i.typ); ty[g] = (ty[g] || 0) + 1; if (/yotpo/i.test(i.typ)) yo++; if (/bazaarvoice/i.test(i.typ)) bz++; });
  var list = all.filter(function (i) { return (AUF.st === "All" || auStat(i) === AUF.st) && (AUF.sec === "All" || i.sec === AUF.sec); }).sort(function (a, b) { return b.day - a.day; });
  function chip(k, v, on) { return '<button data-auf="' + k + "|" + esc(v) + '" aria-pressed="' + on + '">' + esc(v) + "</button>"; }
  var h = '<h3 class="rt">Australia, December 2026</h3><p class="sum"><b>176 disclosures.</b> Compiled by the IronSights breach tracker from company statements, regulator notices and news reports, so each line was first reported by the company or by the press. ' + (st.Confirmed || 0) + " confirmed, " + (st["Under investigation"] || 0) + " under investigation, " + (st["Claimed, not confirmed"] || 0) + " claim, " + (st["Not clear"] || 0) + " unclear. " + Math.round(ty["Supplier or third-party breach"] / 1.76) + " percent came through a supplier: " + yo + " through Yotpo and " + bz + " through Bazaarvoice. " + Math.round(sc["Retail & consumer"] / 1.76) + " percent were retail and consumer businesses.</p>";
  h += '<div class="mini2" style="margin-top:0">How sure we are</div><div class="fchips">' + chip("st", "All", AUF.st === "All") + Object.keys(st).map(function (k) { return chip("st", k, AUF.st === k); }).join("") + '</div><div class="mini2">Industry</div><div class="fchips">' + chip("sec", "All", AUF.sec === "All") + top(sc, 7).map(function (k) { return chip("sec", k, AUF.sec === k); }).join("") + '</div><p class="ms">Showing ' + list.length + ' of 176. Click a line to read it.</p><div class="au">';
  list.forEach(function (i) { h += "<details><summary><b>" + i.day + ' Dec</b><span>' + esc(i.name) + "</span><em>" + esc(auStat(i)) + " . " + esc(i.sec) + "</em></summary><p>" + esc(i.typ) + (i.group && i.group !== "Unknown" ? " . group: " + esc(i.group) : "") + ". " + esc(i.desc) + " " + newsLink(i.name, "Search the news") + "</p></details>"; });
  return h + "</div>";
}
function reporterPop(by) {
  var rs = visRecs().filter(function (r) { return (r.by || []).indexOf(by) >= 0; }), ex = by === "News" && DATA.au.length ? '<div class="clm" style="border-color:#7db3ff;background:rgba(63,140,255,.07)"><b style="color:#7db3ff">Also from the news</b>176 Australian disclosures for December, compiled from company statements and press reports. <button class="lk" data-auf="open|1">Open all 176</button></div>' : "";
  var def = { News: "Reported first by news outlets or in company notices that the press picked up.", Governments: "Published or confirmed by a government agency, police or a regulator.", "Security firms": "Found and published by security vendors or researchers.", "Gang leak sites": "Listed by a ransomware or extortion gang. These are claims.", "Hacktivist claims": "Posted by hacktivist groups. These are claims.", Victims: "Said by the victim itself." }[by] || "";
  return recsPop("Reported by: " + by, def, rs, ex);
}
function surePop(label) {
  var code = label === "Confirmed" ? "ok" : label === "Claim, not confirmed" ? "cl" : "ex", def = { ok: "The victim, a regulator or a government agency said so.", cl: "Only the attacker, a seller or a hacktivist group says so. The victim has not confirmed it.", ex: "The victim is investigating, or reports disagree." }[code], rs = visRecs().filter(function (r) { return r.st[0] === code; });
  return recsPop(label, def, rs);
}
function industryPop(ind) { var rs = visRecs().filter(function (r) { return r.ind === ind; }), sc = DATA.au.length ? IND2SEC[ind] : null, ex = sc ? '<div class="clm" style="border-color:#7db3ff;background:rgba(63,140,255,.07)"><b style="color:#7db3ff">Australia in this industry</b>' + DATA.au.filter(function (i) { return i.month === 12 && i.sec === sc; }).length + ' of the 176 December disclosures. <button class="lk" data-auf="sec|' + esc(sc) + '">Open them</button></div>' : ""; return recsPop(ind, "Reports in this industry in the current view.", rs, ex); }
function techPop(name) { return recsPop(name, "Reports naming this technique.", visRecs().filter(function (r) { return (r.tech || []).some(function (x) { return x[0] === name; }); })); }
function countryPop(id) { if (DATA.au.length && id === 36 && layer !== "ransom" && layer !== "mal") { AUF = { st: "All", sec: "All" }; return auPopHtml(); } return '<div class="ctry">' + dossier(id, true) + "</div>"; }
function sectorPop(name) {
  var rw = DATA.rw, n = rw.sec90[name] || 0, by = {}; Object.keys(rw.pc).forEach(function (a) { var v = rw.pc[a].sec[name]; if (v && ISO[a]) by[NAME[ISO[a]]] = v; });
  return '<h3 class="rt">' + esc(name) + '</h3><p class="sum"><b>' + fmt(n) + " ransomware claims in 90 days</b>, " + (Math.round(n / rw.n90 * 1000) / 10) + " percent of all claims worldwide. Claims are posts on gang leak sites, not confirmed breaches.</p>" + (Object.keys(by).length ? '<div class="mini2">Countries with the most claims in this industry</div>' + barRows(by, 8, 0) : "") + '<p class="ms">Only the top countries have an industry breakdown in the sample.</p><p><button class="lk" data-ew="ind|' + esc(name) + '">Filter Early warning to ' + esc(name) + "</button></p>";
}
function groupPop(name) {
  var rw = DATA.rw, n = rw.grp90[name] || 0, by = {}; Object.keys(rw.pc).forEach(function (a) { var v = rw.pc[a].grp[name]; if (v && ISO[a]) by[NAME[ISO[a]]] = v; });
  return '<h3 class="rt">' + esc(name) + '</h3><p class="sum"><b>' + fmt(n) + " claims in 90 days</b>, " + (Math.round(n / rw.n90 * 1000) / 10) + " percent of all claims worldwide. A gang listing a victim is not proof of a breach.</p>" + (Object.keys(by).length ? '<div class="mini2">Where it is most active (countries where it is a top 4 gang)</div>' + barRows(by, 8, 0) : '<p class="ms">Not among the top gangs for any single country in the sample.</p>') + '<p class="ms">Source: ransomware.live. KRYPTIK keeps counts only, never victim names.</p>';
}
function srvCard(x) { return '<div class="ev" style="cursor:default"><b>' + esc(x.malware) + " server" + '</b><div class="m mono2">' + esc(x.ip_address.replace(/\./g, "[.]")) + ":" + esc(x.port) + " . " + esc(x.as_name) + '</div><span class="c ' + (x.status === "online" ? "cl" : "na") + '">' + esc(x.status === "online" ? "Listed online" : "Offline") + '</span><span class="c na">First seen ' + esc(String(x.first_seen).slice(0, 10)) + '</span><span class="c na">Last online ' + esc(x.last_online) + "</span></div>"; }
function srvPop(title, fl) { var xs = DATA.feo.filter(fl); return '<h3 class="rt">' + esc(title) + '</h3><p class="sum"><b>' + xs.length + " server" + (xs.length > 1 ? "s" : "") + "</b> listed by abuse.ch Feodo Tracker. Addresses are written with brackets so they cannot be clicked by mistake.</p><div class=\"cgrid\">" + xs.map(srvCard).join("") + "</div>"; }
function hibpPop(x) { return '<h3 class="rt">' + esc(x.n) + '</h3><p class="sum"><b>' + fmt(x.count) + " accounts</b> listed on " + esc(x.added) + ". Data included: " + esc((x.data || []).join(", ")) + (x.dom ? ". Site: " + esc(x.dom) : "") + '.</p><div class="sx srcl"><i>Check it yourself</i><ul class="l"><li>' + aLink(x.u, "Have I Been Pwned entry") + '</li></ul></div><p class="ms">Source: Have I Been Pwned, CC BY 4.0.</p>'; }

/* ---------- side panel ---------- */
var GROUPS = [["Supplier or third-party breach", /third|supplier|provider/i, "T1195, T1199"], ["Denial of service", /ddos|denial/i, "T1498"], ["Web skimming", /skim/i, "T1059.007"], ["Social engineering", /social|phish/i, "T1566"], ["Data theft and extortion", /ransom|extort|theft/i, ""], ["Unauthorised access, method not reported", /.*/, ""]];
function groupOf(typ) { for (var i = 0; i < GROUPS.length; i++) if (GROUPS[i][1].test(typ)) return GROUPS[i][0]; return GROUPS[5][0]; }
function recList(list) { return list.map(function (r) { return '<button class="ev" data-rec="' + esc(r.id) + '"><b>' + esc(r.org) + '</b><div class="m">' + esc(dstr(r.date)) + " , " + esc(r.ind) + "</div>" + chips(r) + "</button>"; }).join(""); }
function dossier(cc, inPop) {
  var f = fcur(), list = visRecs().filter(function (r) { return r.cc === cc; }), nm = NAME[cc] || "Pick a country", n = layerCounts()[cc] || 0, a2 = a2of(cc), rw = DATA.rw;
  var unit = layer === "ransom" ? " ransomware claims, " + rwLabel(f) : layer === "mal" ? " botnet servers" : layer === "ddos" && hasRadar() ? " percent of DDoS attacks, " + ddosLabel(f) : " reports";
  var h = (inPop ? "" : '<button class="bk" data-back="1">&larr; All countries</button>') + '<div class="dh"><h3 class="rt" style="margin:0">' + esc(nm) + '</h3><span class="mut">' + fmt(n) + unit + "</span></div>";
  if (layer === "ransom") {
    var c7 = rw.c7[a2] || 0, c30 = rw.c30[a2] || 0, c90 = rw.c90[a2] || 0, c180 = rw.c180[a2] || 0, pc = rw.pc[a2], rank = top(rw.c90, 90).indexOf(a2) + 1;
    if (!c180) h += '<p class="ms">No ransomware claims against this country in the last six months of data.</p>';
    else h += '<div class="cstats"><div><div class="gl"><div><i>7 days</i><b>' + fmt(c7) + '</b></div><div><i>30 days</i><b>' + fmt(c30) + '</b></div><div><i>90 days</i><b>' + fmt(c90) + '</b></div><div><i>6 months</i><b>' + fmt(c180) + '</b></div></div><p class="ms">' + (rank ? "Number " + rank + " in the world over 90 days, " : "") + (Math.round(c90 / rw.n90 * 1000) / 10) + " percent of all claims worldwide.</p></div>" + (pc ? '<div><div class="mini2" style="margin-top:0">Industries named, 90 days</div>' + barRows(pc.sec, 6, 0) + '</div><div><div class="mini2" style="margin-top:0">Gangs most active here, 90 days</div>' + barRows(pc.grp, 4, 0) + "</div>" : "") + "</div>";
    if (f.time === "1") h += '<p class="ms">Claim counts are kept by week, so the 24 hour view shows 7 days.</p>';
    if (list.length) h += '<div class="mini2">Reports KRYPTIK holds for this country</div><div class="cgrid">' + recList(list) + "</div>";
    return h + '<p class="ms">Gangs post these on their leak sites. They are claims, not confirmed breaches, and victim names are not shown or stored here. Source: ransomware.live.</p>';
  }
  if (layer === "ddos" && hasRadar()) {
    var rows = ["7d", "28d", "12w", "24w"].map(function (k) { var w = (DATA.ddos.w[k] || {})[a2] || { l7: 0, l3: 0 }; return '<div><i>' + { "7d": "7 days", "28d": "28 days", "12w": "12 weeks", "24w": "24 weeks" }[k] + "</i><b>" + w.l7 + " . " + w.l3 + "</b></div>"; }).join(""), dl = list.filter(function (r) { return r.kinds.indexOf("ddos") >= 0; });
    h += '<p class="ms">Share of all DDoS attack traffic aimed at this country, as Cloudflare sees it. Left number: web application attacks (layer 7). Right number: network attacks (layer 3). Percent.</p><div class="gl">' + rows + "</div>" + (dl.length ? '<div class="mini2">Reports about DDoS attacks here</div><div class="cgrid">' + recList(dl) + "</div>" : '<p class="ms">No news report about a DDoS attack in this country in the period.</p>');
    return h + '<p class="ms">Source: Cloudflare Radar.</p>';
  }
  if (layer === "mal") {
    var fs = DATA.feo.filter(function (x) { return ISO[x.country] === cc; });
    if (!fs.length) return h + '<p class="ms">Feodo Tracker lists no botnet servers in this country.</p>';
    return h + '<p class="ms">Servers that botnet malware calls home to, from abuse.ch Feodo Tracker. Addresses are written with brackets so they cannot be clicked by mistake.</p><div class="cgrid">' + fs.map(srvCard).join("") + "</div>";
  }
  if (!list.length && !(DATA.au.length && cc === 36 && layer === "all")) {
    var has = K.R.some(function (r) { return r.cc === cc; }), rn = rw.c90[a2] || 0;
    return h + '<p class="ms">' + (has ? "No reports match these filters. Try a longer time period or a different layer." : "KRYPTIK holds no reports for this country yet.") + "</p>" + (rn ? '<p class="ms">Gangs listed ' + fmt(rn) + ' victims here in the last 90 days. <button class="lk" data-layer="ransom">Open the Ransomware layer</button></p>' : "");
  }
  var st = "";
  if (DATA.au.length && cc === 36 && layer === "all" && f.time !== "1" && f.time !== "7") {
    var d = DATA.au.filter(function (i) { return i.month === 12; }), tot = d.length, ic = {}, tc = {};
    d.forEach(function (i) { ic[i.sec] = (ic[i.sec] || 0) + 1; var g = groupOf(i.typ); tc[g] = (tc[g] || 0) + 1; });
    var bars = function (o, tag) { return Object.keys(o).sort(function (a, b) { return o[b] - o[a]; }).slice(0, 5).map(function (k) { var tg = ""; GROUPS.forEach(function (g) { if (g[0] === k) tg = g[2]; }); return '<div class="br2"><span>' + esc(k) + (tag && tg ? " <em>" + esc(tg) + "</em>" : "") + '</span><span class="tr"><i style="width:' + o[k] / tot * 100 + '%"></i></span><span>' + Math.round(o[k] / tot * 100) + "%</span></div>"; }).join(""); };
    st = '<div class="cstats"><div><div class="mini2" style="margin-top:0">Industries, December reports (' + tot + ")</div>" + bars(ic) + '</div><div><div class="mini2" style="margin-top:0">Techniques reported</div>' + bars(tc, true) + '<p class="ms">Technique tags are KRYPTIK\'s reading of the reported type.</p></div><div><div class="mini2" style="margin-top:0">All 176 reports</div><p class="ms">See every disclosure, who reported it and how sure we are.</p><button class="btn" data-auf="open|1">Open all 176 reports</button></div></div>';
  } else if (list.length > 1) {
    var ic2 = {}, by2 = {}, tc2 = {}; list.forEach(function (r) { ic2[r.ind] = (ic2[r.ind] || 0) + 1; (r.by || []).forEach(function (b) { by2[b] = (by2[b] || 0) + 1; }); (r.tech || []).forEach(function (x) { tc2[x[0]] = (tc2[x[0]] || 0) + 1; }); });
    st = '<div class="cstats"><div><div class="mini2" style="margin-top:0">Industries</div>' + barRows(ic2, 5, 0) + '</div><div><div class="mini2" style="margin-top:0">Who reported</div>' + barRows(by2, 5, 0) + '</div><div><div class="mini2" style="margin-top:0">Techniques named</div>' + barRows(tc2, 5, 0) + "</div></div>";
  }
  h += cstatHtml(list) + timelineHtml(list) + officialHtml(list) + (isoOf(cc) ? '<p><button class="pill" data-tofeedcc="' + isoOf(cc) + '" style="cursor:pointer;color:var(--ink)">Open all incidents for ' + esc(nm) + ' in the Threat feed</button></p>' : "");
  h += st;
  var inds = ["All"]; list.forEach(function (r) { if (inds.indexOf(r.ind) < 0) inds.push(r.ind); });
  if (inds.indexOf(indF) < 0) indF = "All";
  h += '<div class="mini2">Reports' + (cc === 36 ? " (headline reports)" : "") + '</div>' + (!inPop && inds.length > 2 ? '<div class="fchips">' + inds.map(function (x) { return '<button data-ind="' + esc(x) + '" aria-pressed="' + (x === indF) + '">' + esc(x) + "</button>"; }).join("") + "</div>" : "");
  h += '<div class="cgrid">' + recList(list.filter(function (r) { return inPop || indF === "All" || r.ind === indF; })) + "</div>";
  return h;
}
function countryCards() {
  var cn = layerCounts(), ids = top(cn, 30), v = visRecs(), unit = layer === "ransom" ? "ransomware claims" : layer === "mal" ? "botnet servers" : layer === "ddos" && hasRadar() ? "percent of DDoS attacks" : "reports";
  if (!ids.length) return '<div class="card dockc"><p class="ms">Nothing matches the filters. Try a longer time period.</p></div>';
  return '<div class="card dockc"><header><h2>Countries</h2><span class="nt" style="margin:0">' + Object.keys(cn).length + " with data. Pick one, or click it on the map, to see everything we hold.</span></header><div class=\"ccards\">" + ids.map(function (id) {
    var rs = v.filter(function (r) { return r.cc === id; }), sub = "";
    if (layer === "ransom") { var pc = DATA.rw.pc[a2of(id)]; sub = pc ? "Top industry: " + top(pc.sec, 1)[0] + ". Busiest gang: " + top(pc.grp, 1)[0] : "Industry breakdown not in the sample"; }
    else if (layer === "mal") sub = DATA.feo.filter(function (x) { return ISO[x.country] === id; }).map(function (x) { return x.malware; }).filter(function (x, i, a) { return a.indexOf(x) === i; }).join(", ");
    else if (DATA.au.length && id === 36 && layer === "all") sub = "176 December disclosures. Latest: " + rs.slice().sort(function (a, b) { return (parseD(b.date) || 0) - (parseD(a.date) || 0); })[0].org;
    else { var ic = {}; rs.forEach(function (r) { ic[r.ind] = (ic[r.ind] || 0) + 1; }); sub = (top(ic, 2).join(", ") || "") + (rs[0] ? ". " + rs.slice().sort(function (a, b) { return (parseD(b.date) || 0) - (parseD(a.date) || 0); })[0].org : ""); }
    return '<button class="cc" data-cc="' + id + '" title="' + esc(sub) + '"><span class="cn1">' + esc(NAME[id] || "") + "</span><b>" + fmt(cn[id]) + "</b></button>";
  }).join("") + "</div></div>";
}
function arcCard(a) { return '<button class="ev" data-arc="' + esc(a.id) + '"><b>' + esc(a.type) + '</b><div class="m">' + (a.u ? "Attacker, source not reported" : esc(NAME[a.f])) + " to " + esc(NAME[a.t]) + "</div><span class='c " + a.st + "'>" + (a.st === "cl" ? "Claim" : "Reported") + "</span>" + (a.u ? '<span class="c na">Origin not reported</span>' : "") + "</button>"; }
function warDock() {
  var arcs = K.A.filter(function (a) { return okArc(a, F.war); });
  if (rec && rec.flow) {
    var ops = rec.flow.ops.map(function (i) { return K.OPS[i]; });
    return '<div class="card dockc"><button class="bk" data-back="1">&larr; All attack lines</button><div class="dh"><h3 class="rt" style="margin:0">' + esc(rec.flow.label) + '</h3><span class="mut">' + ops.length + ' operation' + (ops.length > 1 ? "s" : "") + '</span></div><div class="cgrid">' + ops.map(function (o) { return '<div class="ev" style="cursor:default"><b>' + esc(o[0]) + '</b><div class="m">' + esc(o[1]) + " . " + esc(o[2]) + " . " + esc(o[3]) + '</div><span class="c ' + (o[4] ? "cl" : "ok") + '">' + (o[4] ? "Claim, not confirmed" : "Reported") + '</span><span class="c na">' + esc(o[5]) + "</span></div>"; }).join("") + "</div></div>";
  }
  if (rec && rec.circ) return '<div class="card dockc"><button class="bk" data-back="1">&larr; All attack lines</button><div class="dh"><h3 class="rt" style="margin:0">' + esc(rec.circ.label) + '</h3><span class="mut">' + rec.circ.arcs.length + ' attack line' + (rec.circ.arcs.length > 1 ? "s" : "") + '</span></div><div class="cgrid">' + rec.circ.arcs.map(arcCard).join("") + "</div></div>";
  return '<div class="card dockc"><header><h2>Attack lines</h2><span class="nt" style="margin:0">' + arcs.length + " on the map. Click a line on the map, or a card, for who, how and why.</span></header><div class=\"cgrid\">" + arcs.map(arcCard).join("") + "</div></div>";
}
function paintDock() { var el = $("#dock"); if (!el) return; el.innerHTML = cur === "war" ? warDock() : selC ? '<div class="card dockc">' + dossier(selC) + "</div>" : countryCards(); }
function paintRail() { paintDock(); }

/* ---------- views ---------- */
var TIMES = [["Last 24 hours", "1"], ["Last 7 days", "7"], ["Last 30 days", "30"], ["Last 90 days", "90"], ["All time", "all"]], BYS = ["Everyone", "Governments", "Security firms", "News", "Gang leak sites", "Hacktivist claims"], STS = ["Confirmed and claimed", "Confirmed only", "Claims only"];
function selHtml(attr, key, label, opts, cur2, tip) { return '<label class="fl"><span>' + label + '</span><select ' + attr + '="' + key + '" title="' + esc(tip) + '">' + opts.map(function (o) { var v = Array.isArray(o) ? o[1] : o, l = Array.isArray(o) ? o[0] : o; return '<option value="' + esc(v) + '"' + (String(cur2) === String(v) ? " selected" : "") + ">" + esc(l) + "</option>"; }).join("") + "</select></label>"; }
function filtersHtml() {
  var f = fcur(); return selHtml("data-f", "time", "Time", TIMES, f.time, "Show reports first published in this period") + selHtml("data-f", "by", "Reported by", BYS, f.by, "Who published the report") + selHtml("data-f", "st", "Status", STS, f.st, "Confirmed means the victim or an agency said so") + selHtml("data-f", "region", "Region", Object.keys(REG), f.region, "Zoom the map to a region");
}
function stageHtml(extra) {
  return '<div class="card stage"><div class="chips">' + extra + '</div><div class="zoom"><button id="zi" aria-label="Zoom in">+</button><button id="zo" aria-label="Zoom out">&minus;</button><button id="zr" aria-label="Reset view" style="font-size:13px">1x</button></div><canvas id="mc" role="img" aria-label="World map of reported cyber incidents"></canvas><div class="legend"><span><span class="ln"></span>Reported</span><span><span class="ln d"></span>Claimed</span><span><span class="ln g"></span>Source not reported</span></div></div>';
}
function belowHtml() {
  var f = fcur(), cn = layerCounts(), v = visRecs().slice().sort(function (a, b) { return (parseD(b.date) || 0) - (parseD(a.date) || 0); }), rw = DATA.rw, byC = {}, c1, c2, c3;
  Object.keys(cn).forEach(function (id) { byC[NAME[id] || "Country " + id] = cn[id]; });
  function cpf(k) { return countryPop(numByName(k)); }
  function card(title, sub, body, foot) { return '<div class="card bc"><header><h2>' + title + "</h2>" + (sub ? '<span class="nt" style="margin:0">' + sub + "</span>" : "") + "</header>" + body + (foot ? '<p class="nt fo">' + foot + "</p>" : "") + "</div>"; }
  if (layer === "ransom") {
    var tot = sum(cn);
    c1 = card("Where claims land", fmt(tot) + " claims, " + rwLabel(f), barRows(byC, 9, tot, cpf) + '<div class="mini2">Pace, whole world</div><div class="br2"><span>Last 7 days</span><span></span><span>' + fmt(rw.n7) + '</span></div><div class="br2"><span>Last 30 days</span><span></span><span>' + fmt(rw.n30) + '</span></div><div class="br2"><span>Last 90 days</span><span></span><span>' + fmt(rw.n90) + "</span></div>", "Click a country for its industries, gangs and reports. " + fmt(rw.c90["??"] || 0) + " claims in 90 days do not state a country.");
    c2 = card("Industries and groups", "90 days, worldwide", '<div class="mini2" style="margin-top:0">Industries named</div>' + barRows(rw.sec90, 8, 0, sectorPop) + '<div class="mini2">Most active gangs</div>' + barRows(rw.grp90, 6, 0, groupPop), "Click one to see where it is concentrated. Claims are not confirmed breaches. Source: ransomware.live.");
    c3 = card("Claims per day", "worldwide, 60 days", '<canvas id="spw" class="ch" style="width:100%;height:230px;display:block"></canvas><p class="ms">Hover a bar for the day and the number.</p><div class="mini2">Notable cases KRYPTIK holds</div>' + v.slice(0, 4).map(function (r) { return '<button class="br2" data-rec="' + esc(r.id) + '"><span>' + esc(r.org) + "</span><span></span><span>" + esc(r.date) + "</span></button>"; }).join(""), "Click a case to read it.");
  } else if (layer === "mal") {
    var fam = {}, asn = {}; DATA.feo.forEach(function (x) { fam[x.malware] = (fam[x.malware] || 0) + 1; var a0 = x.as_name.split(" ")[0]; asn[a0] = (asn[a0] || 0) + 1; });
    c1 = card("Where the servers are", DATA.feo.length + " listed", barRows(byC, 9, 0, cpf) + '<div class="mini2">Status</div><div class="br2"><span>Listed online</span><span></span><span>' + DATA.feo.filter(function (x) { return x.status === "online"; }).length + '</span></div><div class="br2"><span>Offline</span><span></span><span>' + DATA.feo.filter(function (x) { return x.status !== "online"; }).length + "</span></div>", "Source: abuse.ch Feodo Tracker, CC0.");
    c2 = card("Malware and hosting", "", '<div class="mini2" style="margin-top:0">Malware families</div>' + barRows(fam, 6, 0, function (k) { return srvPop(k, function (x) { return x.malware === k; }); }) + '<div class="mini2">Hosting networks</div>' + barRows(asn, 6, 0, function (k) { return srvPop(k, function (x) { return x.as_name.split(" ")[0] === k; }); }), "Hosting names are the networks the servers sit on. Most are big cloud providers.");
    c3 = card("What this layer will hold", "", '<p class="ms" style="margin-top:0">Feodo Tracker is small today, and every server listed was last online in March 2026. Other abuse.ch feeds (URLhaus, ThreatFox) now need a free key. With one, this layer would show live malware download sites and indicators by country.</p><div class="mini2">Added in the build, in order</div><ul class="l"><li>URLhaus: sites serving malware now</li><li>ThreatFox: indicators tied to named malware</li><li>Counts per country, per week</li></ul>', "No key was requested for this prototype.");
  } else {
    var ind = {}, tech = {}, bys = {}, sts = {}; v.forEach(function (r) { var sl = r.st[0] === "ok" ? "Confirmed" : r.st[0] === "cl" ? "Claim, not confirmed" : "Under investigation"; sts[sl] = (sts[sl] || 0) + 1; ind[r.ind] = (ind[r.ind] || 0) + 1; (r.tech || []).forEach(function (x) { tech[x[0]] = (tech[x[0]] || 0) + 1; }); (r.by || []).forEach(function (b) { bys[b] = (bys[b] || 0) + 1; }); });
    c1 = card("Where reports land", v.length + " reports in view", barRows(byC, 8, 0, cpf, true) + '<div class="mini2">Who reported them</div>' + barRows(bys, 5, 0, reporterPop) + '<div class="mini2">How sure we are</div>' + barRows(sts, 3, 0, surePop), "Click any row for the summary, the sources and the reports.");
    c2 = card("Industries and techniques", "", '<div class="mini2" style="margin-top:0">Industries</div>' + barRows(ind, 8, 0, industryPop) + '<div class="mini2">Techniques named</div>' + barRows(tech, 6, 0, techPop), "Click one for the reports behind it.");
    c3 = card("Reports per day", "", '<div class="mini2" style="margin-top:0">Ransomware claims worldwide, 60 days</div><canvas id="spw" class="ch" style="width:100%;height:130px;display:block"></canvas><div class="mini2">Reports KRYPTIK holds, all countries, 60 days</div><canvas id="spk" class="ch" style="width:100%;height:150px;display:block"></canvas><div class="mini2">Newly listed breached sites</div>' + (DATA.hibp || []).slice(0, 5).map(function (x) { return '<button class="br2" data-pop="' + pk(function () { return hibpPop(x); }) + '"><span>' + esc(x.n) + '</span><span></span><span>' + fmt(x.count) + "</span></button>"; }).join("") || '<p class="ms">None listed in the last 60 days.</p>', "Hover a bar for the day. Click a bar to read that day's reports. Breached sites: Have I Been Pwned, CC BY 4.0.");
  }
  if (layer === "ddos" && hasRadar()) c1 = card("Where DDoS attacks land", ddosLabel(f), barRows(byC, 10, 0, cpf), "Percent of DDoS attack traffic aimed at each country, web and network attacks averaged. Source: Cloudflare Radar.");
  return '<div class="below">' + c1 + c2 + c3 + "</div>";
}

/* ---------- live ledger: every reported incident, newest first, with an honest status ---------- */
var LG = { st: "all", n: 30 };
var LGS = [["all", "All"], ["victim", "Confirmed by the victim"], ["agency", "Published by an agency or regulator"], ["claim", "Claimed, not confirmed"], ["press", "Reported by the press or a security firm"]];
var KINDL = { ransom: "Ransomware", supplier: "Supplier breach", ddos: "Denial of service", skim: "Web skimming", phish: "Phishing", ai: "AI-agent attack", filing: "Breach notice", breach: "Data breach or leak", malware: "Malware", outage: "Outage", hacktivism: "Hacktivism", aisys: "Attack on an AI system", state: "State-linked activity", attack: "Cyber attack" };
function stKey(r) { var t = (r.st && r.st[1]) || ""; if (r.st[0] === "cl") return "claim"; if ((r.kinds || []).indexOf("filing") >= 0 || /agency|regulator/i.test(t) || (r.by || [])[0] === "Governments") return "agency"; if (/confirmed by the victim/i.test(t)) return "victim"; return "press"; }
function agoTxt(iso) { var t = new Date(iso).getTime(); if (isNaN(t)) return ""; var m = Math.max(0, Math.round((Date.now() - t) / 6e4)); return m < 60 ? Math.max(1, m) + " min ago" : m < 1440 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " d ago"; }
function ledgerBase() { var f = fcur(); return K.RA.filter(function (r) { return (layer === "all" || inLayer(r.kinds)) && okRec(r, f); }).sort(function (a, b) { return String(b.iso).localeCompare(String(a.iso)); }); }
function toFeed(cc) { var h = "#/feed/incidents" + (cc ? "?cc=" + cc : ""); if (window.parent !== window) window.parent.location.hash = h; else location.href = "./" + h; }
function isoOf(num) { var k = null; Object.keys(ISO).forEach(function (a) { if (ISO[a] === num) k = a; }); return k; }
function ledgerInner() {
  var base = ledgerBase(), list = base.slice(0, 8);
  var rows = list.map(function (r) {
    var k = (r.kindsRaw || []).filter(function (x) { return KINDL[x]; })[0];
    return '<button class="lgr" data-rec="' + esc(r.id) + '"><span class="t">' + esc(agoTxt(r.iso)) + '</span><span class="cn">' + esc(NAME[r.cc] || (r.rg ? "Region: " + r.rg : "Country not stated")) + '</span><span class="m"><b>' + esc(r.org) + "</b><small>" + esc((k ? KINDL[k] + " . " : "") + r.ind) + '</small></span><span class="s">' + chips(r) + '</span><span class="src">' + esc(r.src) + "</span></button>";
  }).join("");
  return '<header><h2>Latest reported incidents</h2><span class="nt" style="margin:0">Newest first. Click one for the report and its source.</span></header>' + (rows ? '<div class="lgl">' + rows + '</div><button class="pill lgm" data-tofeed="1">Open all ' + fmt(base.length) + " reported incidents in the Threat feed</button>" : '<p class="ms">Nothing matches these filters. Try a longer time period.</p>');
}
function ledgerHtml() { return '<section class="card lgs" id="ledger">' + ledgerInner() + "</section>"; }
document.addEventListener("click", function (ev) { var f = ev.target.closest && ev.target.closest("[data-tofeed],[data-tofeedcc]"); if (f) toFeed(f.dataset.tofeedcc || ""); });
function cstatHtml(list) {
  var by = { victim: [], agency: [], claim: [], press: [] }; list.forEach(function (r) { by[stKey(r)].push(r); });
  var cell = function (n, label, rs, ttl) { return '<button class="lgst" ' + (rs.length ? 'data-pop="' + pk(function () { return recsPop(ttl, "", rs); }) + '"' : "disabled") + "><i>" + fmt(n) + "</i><span>" + label + "</span></button>"; };
  return '<div class="lgsts">' + cell(list.length, "reports in the period", list, "All reports") + cell(by.victim.length, "confirmed by the victim", by.victim, "Confirmed by the victim") + cell(by.agency.length, "published by an agency or regulator", by.agency, "Published by an agency or regulator") + cell(by.claim.length, "claimed, not confirmed", by.claim, "Claimed, not confirmed") + "</div>";
}
function timelineHtml(list) {
  var l = list.slice().sort(function (a, b) { return String(b.iso).localeCompare(String(a.iso)); }).slice(0, 8);
  if (!l.length) return "";
  var cls = { victim: "gr", agency: "gr", claim: "am", press: "" };
  return '<div class="mini2">Timeline</div><ul class="tlv2">' + l.map(function (r) { return '<li class="' + cls[stKey(r)] + '"><button data-rec="' + esc(r.id) + '"><b>' + esc(r.org) + "</b><span>" + esc(r.st[1]) + " . " + esc(agoTxt(r.iso)) + " . " + esc(r.src) + "</span></button></li>"; }).join("") + "</ul>";
}
function officialHtml(list) {
  var s = {}; list.forEach(function (r) { if (stKey(r) === "agency") s[r.src] = (s[r.src] || 0) + 1; });
  var k = Object.keys(s); return '<div class="mini2">Official sources for this country</div><p class="ms" style="margin-top:0">' + (k.length ? esc(k.join(", ")) + ". Agencies and regulators that published about it in the period." : "No agency or regulator published about this country in the period.") + "</p>";
}
function mapView() {
  var layers = '<div class="layers" role="group" aria-label="Map layer">' + LAYERS.map(function (l) { return '<button data-layer="' + l[0] + '" aria-pressed="' + (layer === l[0]) + '">' + l[1] + (l[0] === "all" ? "" : " <em>" + fmt(layerTotal(l[0])) + "</em>") + "</button>"; }).join("") + "</div>";
  var vr = visRecs(), cn = layerCounts(), arcs = K.A.filter(function (a) { return inLayer(a.kinds) && okArc(a, fcur()); }), kp;
  function chip(b, t) { return '<div class="chip2"><b>' + b + "</b><span>" + t + "</span></div>"; }
  if (layer === "ransom") kp = chip(fmt(sum(cn)), "claims, " + rwLabel(fcur())) + chip(Object.keys(cn).length, "countries named") + chip(esc(top(DATA.rw.grp90, 1)[0]), "busiest gang, 90 days");
  else if (layer === "mal") kp = chip(DATA.feo.length, "botnet servers listed") + chip(DATA.feo.filter(function (x) { return x.status === "online"; }).length, "listed online") + chip(Object.keys(cn).length, "countries");
  else if (layer === "ddos" && hasRadar()) kp = chip(esc(NAME[+top(cn, 1)[0]] || ""), "most targeted, " + ddosLabel(fcur())) + chip(Object.keys(cn).length, "countries measured") + chip(vr.filter(function (r) { return r.kinds.indexOf("ddos") >= 0; }).length, "news reports of DDoS attacks");
  else kp = chip(Object.keys(cn).length - (cn[9999] ? 1 : 0), "countries with reports") + chip(vr.filter(function (r) { return r.kinds.indexOf("ai") >= 0; }).length, "report threat actors using AI") + chip(arcs.filter(function (a) { return a.u; }).length, "lines, source not reported");
  return layers + stageHtml(kp) + '<div id="dock" class="dock" aria-live="polite"></div>' + belowHtml();
}
function warView() {
  var f = F.war, arcs = K.A.filter(function (a) { return okArc(a, f); });
  var kp = '<div class="chip2"><b>' + arcs.length + '</b><span>attack lines</span></div><div class="chip2"><b>' + arcs.filter(function (a) { return a.st === "cl"; }).length + '</b><span>unverified claims</span></div>';
  return '<div class="banner">Cyber war covers every country, not one conflict. Lines run from the reported source to the target. Open any line for who, how and why. Below, see how everything connects in two ways.</div>' + stageHtml(kp) + '<div id="dock" class="dock"></div><div class="card" style="margin-top:16px"><header><h2>How it connects</h2><div class="vt"><button data-fv="flow" aria-pressed="' + (flowView === "flow") + '">Flow</button><button data-fv="circle" aria-pressed="' + (flowView === "circle") + '">Circle</button></div></header><p class="nt" style="margin:-4px 0 8px">' + (flowView === "flow" ? "Each band is one or more operations: who, how, which industry, where. Click a name or a band. Amber bands are unverified claims." : "Countries around the ring. A line runs from the source to the target. The Attacker chip stands for a source that was not reported. Click a country or a line.") + '</p><div id="flow" class="flow"></div></div>';
}
function nm0(cc) { return cc ? NAME[cc] : "Global or several"; }
function aiList() { return K.D.filter(function (c) { var m = K.DM[c.id] || { cc: 0, ind: "Several", by: [] }; return (AF.cc === "All" || nm0(m.cc) === AF.cc) && (AF.ind === "All" || m.ind === AF.ind) && (AF.by === "All" || m.by.indexOf(AF.by) >= 0) && (!AF.q || (c.t + " " + c.s + " " + c.who).toLowerCase().indexOf(AF.q.toLowerCase()) >= 0); }); }
function deckHtml() {
  var l = aiList(); if (!l.length) return '<p class="ms">No cards match. Clear a filter or the search box.</p>';
  var more = l.length > AF.n ? '<button class="pill" data-more="1" style="cursor:pointer;color:var(--ink);grid-column:1/-1;justify-self:center">Show ' + Math.min(36, l.length - AF.n) + " more (" + (l.length - AF.n) + " left)</button>" : "";
  return l.slice(0, AF.n).map(function (c) { return '<button class="dk" data-deck="' + c.id + '"><span class="dw">' + esc(c.who) + " . " + esc(c.d) + "</span><b>" + esc(c.t) + "</b><p>" + esc(c.s) + "</p><span>" + c.chips.map(function (x) { return '<span class="c ' + (/Victim|Vendor|Government|Confirmed/.test(x) ? "ai" : "na") + '">' + esc(x) + "</span>"; }).join("") + "</span></button>"; }).join("") + more;
}
function aiView() {
  var inds = ["All"], ccs = ["All"], bys = ["All", "Governments", "Security firms", "News"]; K.D.forEach(function (c) { var m = K.DM[c.id]; if (inds.indexOf(m.ind) < 0) inds.push(m.ind); if (ccs.indexOf(nm0(m.cc)) < 0) ccs.push(nm0(m.cc)); });
  var flt = selHtml("data-a", "cc", "Country", ccs, AF.cc, "Where the victims are") + selHtml("data-a", "ind", "Industry", inds, AF.ind, "The victim's industry") + selHtml("data-a", "by", "Reported by", bys, AF.by, "Who says AI was used") + '<label class="fl"><span>Search</span><input type="search" data-aq value="' + esc(AF.q) + '" placeholder="Name, tool or place" aria-label="Search cards"></label>';
  return '<div class="banner" style="border-left-color:#7db3ff;background:rgba(63,140,255,.07)"><b>AI-agent attacks</b> lists reports of threat actors using AI agents and AI tools to carry out attacks: scanning, finding flaws, stealing credentials and moving through networks automatically. KRYPTIK itself uses no AI. A report only appears here when the victim, a government or a security firm says AI was used, and each card says who.</div>' + '<div class="ewf" style="margin-top:16px"><div class="filters">' + flt + '</div></div><div class="deck" id="deckbox">' + deckHtml() + "</div>";
}
function openDeck(id) { var c = K.D.filter(function (x) { return x.id === id; })[0]; if (c && recById(c.recId)) openPop(recHtml(recById(c.recId)), false); }
function ewRecs() {
  return K.R.filter(function (r) {
    var c = EW.country === "All" || NAME[r.cc] === EW.country, reg = true;
    if (EW.region !== "World") { var b = REG[EW.region], p = CT[r.cc]; reg = !!p && p[0] >= b[0] && p[0] <= b[2] && p[1] >= b[1] && p[1] <= b[3]; }
    var ind = EW.ind === "All" || r.ind === EW.ind, kind = EW.kind === "All" || (r.kinds || []).indexOf(EW.kind) >= 0, tech = true;
    if (EW.tech !== "All") { var g = GROUPS.filter(function (x) { return x[0] === EW.tech; })[0]; tech = (r.tech || []).some(function (x) { return g[1].test(x[0]); }) || (r.kinds || []).some(function (k) { return g[1].test(k); }); }
    return c && reg && ind && kind && tech;
  });
}
var IND2SEC = { "Retail": "Retail & consumer", "Healthcare": "Healthcare", "Government": "Government", "Financial services": "Financial services", "Technology": "Technology", "Transport and logistics": "Transport & logistics" };
function ewSel() {
  var cset = {}; K.R.forEach(function (r) { cset[NAME[r.cc]] = 1; }); Object.keys(DATA.rw.c90).forEach(function (a) { if (ISO[a] && DATA.rw.c90[a] >= 5) cset[NAME[ISO[a]]] = 1; }); delete cset[undefined];
  var iset = {}; K.R.forEach(function (r) { if (r.ind !== "Several" && r.ind !== "Not named" && r.ind !== "Other") iset[r.ind] = 1; }); Object.keys(DATA.rw.sec90).forEach(function (k) { iset[k] = 1; });
  return [["Country", "country", ["All"].concat(Object.keys(cset).sort())], ["Region", "region", Object.keys(REG)], ["Industry", "ind", ["All"].concat(Object.keys(iset).sort())], ["Technique", "tech", ["All"].concat(GROUPS.slice(0, 5).map(function (g) { return g[0]; }))], ["Application", "app", ["All"].concat(DATA.vendors)], ["Threat type", "kind", [["All", "All"], ["AI-agent attacks", "ai"], ["Ransomware", "ransom"], ["Supplier breach", "supplier"], ["DDoS", "ddos"], ["Fraud and skimming", "fraud"]]]];
}
function kevRecent(days, app) { var lim = new Date(NOW.getTime() - days * 864e5), ls = lim.getFullYear() + "-" + ("0" + (lim.getMonth() + 1)).slice(-2) + "-" + ("0" + lim.getDate()).slice(-2); return DATA.kev.filter(function (k) { return k.added >= ls && (app === "All" || k.vendor === app); }).length; }
var SIGX = { c7: "Ransomware claims posted on gang leak sites in the last 7 days, compared with the usual week over the last 30 days. A rise means gangs are posting faster than normal. A claim is not a confirmed breach.", c30: "All ransomware claims in the last 30 days, with the 90 day total for context.", kev: "Flaws that CISA has confirmed are being exploited and added to its Known Exploited Vulnerabilities list. New entries mean attacks are happening now, so they are the first to patch.", warn: "Advisories published in the last 7 days by government agencies such as CISA, the UK NCSC, CERT-EU, the Canadian Cyber Centre and JPCERT. While at least one is out, the level goes up one step.", au: "Australian organisations disclosed 176 incidents in December 2026 against 25 in November, from the IronSights tracker." };
function sg(k, v, sub, key) { return '<button class="sg" data-pop="' + pk(function () { return '<h3 class="rt">' + k + '</h3><p class="sum">' + esc(SIGX[key]) + "</p>" + (key === "warn" ? '<ul class="l">' + (DATA.adv || []).map(function (a) { return "<li>" + aLink(a.u, a.t) + ' <span class="mut">' + esc(a.s) + " . " + esc(a.d) + "</span></li>"; }).join("") + "</ul>" : ""); }) + '"><span>' + k + "</span><b>" + v + "</b><em>" + sub + "</em></button>"; }
function cardE(title, sub, body, foot) { return '<div class="card bc"><header><h2>' + title + "</h2>" + (sub ? '<span class="nt" style="margin:0">' + sub + "</span>" : "") + "</header>" + body + (foot ? '<p class="nt fo">' + foot + "</p>" : "") + "</div>"; }
function outView() {
  var rw = DATA.rw, cn = EW.country, al = cn === "All", a2 = al ? "" : a2of(numByName(cn)), isAU = cn === "Australia" && DATA.au.length > 0, recs = ewRecs().slice().sort(function (a, b) { return (parseD(b.date) || 0) - (parseD(a.date) || 0); });
  var c7 = al ? rw.n7 : rw.c7[a2] || 0, c30 = al ? rw.n30 : rw.c30[a2] || 0, c90 = al ? rw.n90 : rw.c90[a2] || 0, avg = c30 / 4.29, ratio = avg ? c7 / avg : 0, enough = c90 >= 30, adv = DATA.adv || [], warn = adv.length > 0;
  var base = ratio > 2 ? 3 : ratio > 1.25 ? 2 : ratio >= 0.8 ? 1 : 0, lvl = enough ? Math.min(3, base + (warn ? 1 : 0)) : -1, W = ["Normal", "Elevated", "High", "Severe"], WC = ["var(--g)", "#ffb347", "var(--r)", "#ff5f8a"];
  var k7 = kevRecent(7, EW.app), k30 = kevRecent(30, EW.app);
  var filt = ewSel().map(function (x) { return selHtml("data-e", x[1], x[0], x[2], EW[x[1]], "Narrow the early warning to this " + x[0].toLowerCase()); }).join("");
  var scope = al ? "the world" : cn;
  /* threat level */
  var bars = [0, 1, 2, 3].map(function (j) { return "<i" + (j <= lvl ? ' class="on' + (j + 1) + '"' : "") + "></i>"; }).join("");
  var lv = lvl < 0 ? '<div class="bgn" style="color:var(--dim)">Not enough data</div><p class="nt">Fewer than 30 ransomware claims in 90 days for ' + esc(cn) + ", so a level would be a guess. Pick the world or a larger country.</p>" : '<div class="bgn" style="color:' + WC[lvl] + '">' + W[lvl] + '</div><div class="regime">' + bars + '</div><p class="nt" style="margin:0">Level ' + (lvl + 1) + " of 4. It starts from how the last 7 days of ransomware claims compare with the month before, then goes up one step while an official warning is in force. It describes what is happening now. It does not predict.</p>";
  var sig = sg("Ransomware claims, 7 days", fmt(c7), avg >= 3 ? (ratio >= 1 ? "x" + ratio.toFixed(1) + " the usual week" : Math.round(ratio * 100) + " percent of the usual week") : "too few to compare", "c7") + sg("Ransomware claims, 30 days", fmt(c30), fmt(c90) + " in 90 days", "c30") + sg("Flaws added to CISA's list" + (EW.app !== "All" ? " for " + esc(EW.app) : ""), k7 + " in 7 days", k30 + " in 30 days", "kev") + sg("Official warnings in force", warn ? String(adv.length) : "None", warn ? "Agency advisories in the last 7 days. Click for the list" : "No agency advisory in the last 7 days", "warn");
  if (isAU) sig += sg("Australian disclosures", "176 in December", "25 in November", "au");
  var lc = cardE("Threat level for " + esc(scope), lvl >= 0 ? '<span class="c cl">Level ' + (lvl + 1) + ' of 4 . KRYPTIK\'s rule, not a forecast</span>' : "", lv + '<p style="margin:8px 0 0"><button class="lk" data-pop="' + pk(methodPop) + '">How this level is worked out</button></p><div class="mini2">What it is built from</div>' + sig + '<div class="mini2">Ransomware claims per day, world, 60 days</div><canvas id="sp4" class="ch" style="width:100%;height:100%;min-height:190px;flex:1;display:block"></canvas>', "KRYPTIK's own rule, shown in full. The filters narrow the lists, not the level.");
  /* reports that match */
  var auPart = "", d = DATA.au.filter(function (i) { return i.month === 12 && (EW.ind === "All" || i.sec === IND2SEC[EW.ind]) && (EW.tech === "All" || groupOf(i.typ) === EW.tech); });
  if (isAU && EW.kind === "All" && EW.app === "All") auPart = '<p class="nt" style="margin:0 0 6px">Australia, December 2026: <b style="color:var(--ink)">' + d.length + "</b> of 176 disclosures (" + Math.round(d.length / 1.76) + ' percent) match.</p><canvas id="sp3" style="width:100%;height:90px;display:block"></canvas>';
  var indClaims = ""; if (al && EW.ind !== "All" && rw.sec90[EW.ind]) indClaims = '<p class="nt" style="margin:0 0 6px">Ransomware claims in ' + esc(EW.ind) + ", 90 days: <b style=\"color:var(--ink)\">" + fmt(rw.sec90[EW.ind]) + "</b> (" + Math.round(rw.sec90[EW.ind] / rw.n90 * 100) + " percent of all claims).</p>";
  var rc = cardE("Reports that match", recs.length + " reports held", (auPart || '<p class="nt" style="margin:0 0 6px">' + fmt(c90) + " ransomware claims for " + esc(scope) + " in 90 days, as claims on leak sites.</p>") + indClaims + (recList(recs.slice(0, 6)) || '<p class="ms">No reports match these filters in the sample. Widen a filter, or switch to the world.</p>'), "Newest first. Open one to read the full record.");
  /* likely exploited */
  var det = DATA.cve || {}, ep = DATA.epss.slice().sort(function (a, b) { return b.epss - a.epss; }).filter(function (x) { var dd = det[x.cve]; return EW.app === "All" || (dd && (dd.prod || []).join(" ").toLowerCase().indexOf(EW.app.toLowerCase()) >= 0); }).slice(0, 8);
  var kev = DATA.kev.filter(function (k) { return EW.app !== "All" && k.vendor === EW.app; }).sort(function (a, b) { return a.added < b.added ? 1 : -1; }).slice(0, 4);
  var kevH = kev.length ? '<div class="mini2" style="margin-top:0">Exploited now in ' + esc(EW.app) + "</div>" + kev.map(function (k) { return '<button class="cvr" data-kev="' + esc(k.id) + '"><b>' + esc(k.id) + "</b><span>" + esc(k.product) + (k.ransom ? " <u>ransomware</u>" : "") + "</span><em>" + esc(k.added) + "</em></button>"; }).join("") + '<div class="mini2">Likely to be exploited next</div>' : "";
  var xc = cardE("Flaws most likely to be exploited next", "", kevH + '<p class="nt" style="margin:-4px 0 8px">Chance each flaw is exploited in the next 30 days, from FIRST\'s EPSS. None are on CISA\'s exploited list yet. Click one for the facts and what to do.</p>' + (ep.map(function (x) { var dd = det[x.cve] || {}; return '<button class="cvr" data-cve="' + esc(x.cve) + '"><b>' + esc(x.cve) + "</b><span>" + esc((dd.prod || [])[0] || String(dd.desc || "See the advisory").replace(/\s+/g, " ").slice(0, 46) + "...") + '</span><em><i class="tr2"><i style="width:' + x.epss * 100 + '%"></i></i> ' + Math.round(x.epss * 100) + "%</em></button>"; }).join("") || '<p class="ms">None of the top flaws by EPSS are in ' + esc(EW.app) + ".</p>") + '<div class="mini2">How to use this list</div><ul class="l"><li>Check whether you run the product. Click a flaw to see what it is.</li><li>Fix the highest percentages first, starting with anything facing the internet.</li><li>Watch CISA\'s list. Flaws like these join it once attacks are confirmed.</li><li>If you cannot patch, cut off internet access to the product until you can.</li></ul>', "EPSS is the best known public predictor and still misses a lot: one study found only about 1 in 5 later-exploited flaws scored above 50 percent beforehand.");
  /* exposure */
  var sect, stot, sub, extra = "";
  if (isAU) { sect = {}; DATA.au.filter(function (i) { return i.month === 12; }).forEach(function (i) { sect[i.sec] = (sect[i.sec] || 0) + 1; }); stot = 176; sub = "Australian disclosures by industry, December"; var tc = {}; DATA.au.filter(function (i) { return i.month === 12; }).forEach(function (i) { var g = groupOf(i.typ); tc[g] = (tc[g] || 0) + 1; }); extra = '<div class="mini2">How it happened, as reported</div>' + barRows(tc, 5, 176, function (k) { var l = DATA.au.filter(function (i) { return i.month === 12 && groupOf(i.typ) === k; }); return '<h3 class="rt">' + esc(k) + '</h3><p class="sum"><b>' + l.length + " of the 176 December disclosures.</b></p><div class=\"au\">" + l.map(function (x) { return "<details><summary><b>" + x.day + ' Dec</b><span>' + esc(x.name) + "</span><em>" + esc(auStat(x)) + "</em></summary><p>" + esc(x.typ) + ". " + esc(x.desc) + "</p></details>"; }).join("") + "</div>"; }); }
  else if (al) { sect = rw.sec90; stot = rw.n90; sub = "Ransomware claims by industry, 90 days, worldwide"; var cc2 = {}; Object.keys(rw.c90).forEach(function (a) { if (ISO[a]) cc2[NAME[ISO[a]]] = rw.c90[a]; }); extra = '<div class="mini2">By country (click to filter)</div>' + Object.keys(cc2).sort(function (a, b) { return cc2[b] - cc2[a]; }).slice(0, 6).map(function (k) { return '<button class="br2" data-ew="country|' + esc(k) + '"><span>' + esc(k) + '</span><span class="tr"><i style="width:' + cc2[k] / cc2[top(cc2, 1)[0]] * 100 + '%"></i></span><span>' + Math.round(cc2[k] / rw.n90 * 100) + "%</span></button>"; }).join(""); }
  else { sect = rw.pc[a2] ? rw.pc[a2].sec : {}; stot = c90; sub = "Ransomware claims by industry in " + esc(cn) + ", 90 days"; extra = '<div class="mini2">Share of the world</div><div class="br2"><span>' + esc(cn) + '</span><span class="tr"><i style="width:' + Math.min(100, c90 / rw.n90 * 100 * 3) + '%"></i></span><span>' + Math.round(c90 / rw.n90 * 1000) / 10 + "%</span></div>"; }
  var ec = cardE("Where exposure concentrates", "", '<p class="nt" style="margin:0 0 6px">' + sub + "</p>" + (Object.keys(sect).length ? barRows(sect, 8, stot, isAU ? function (k) { AUF = { st: "All", sec: k }; return auPopHtml(); } : sectorPop) : '<p class="ms">No industry breakdown for this country yet.</p>') + extra, "Percent of " + fmt(stot) + " " + (isAU ? "disclosures" : "claims") + ". Claims are not confirmed breaches.");
  /* gangs */
  var grp = al ? rw.grp90 : rw.pc[a2] ? rw.pc[a2].grp : {}, wk = []; for (var q = 0; q < 8; q++) { var sx = 0; for (var z = 0; z < 7; z++) sx += rw.daily[59 - q * 7 - z] || 0; wk.push(sx); }
  var gc = cardE("Who is behind it", "", '<p class="nt" style="margin:0 0 6px">Most active ransomware gangs for ' + esc(scope) + ", 90 days, by claims posted</p>" + (Object.keys(grp).length ? barRows(grp, 8, 0, groupPop) : '<p class="ms">No gang data for this country yet.</p>') + '<div class="mini2">Claims per week, whole world, latest first</div>' + wk.map(function (v2, i) { return '<div class="br2"><span>' + (i ? i + " weeks ago" : "This week") + '</span><span class="tr"><i style="width:' + v2 / Math.max.apply(null, wk) * 100 + '%"></i></span><span>' + fmt(v2) + "</span></div>"; }).join(""), "Gangs post claims on leak sites. A gang listing a victim is not proof of a breach. Source: ransomware.live.");
  /* what to do */
  var todo = [["Patch internet-facing flaws fast, newest first. CISA added " + k7 + " flaws to its exploited list in the last 7 days.", "CISA exploited list"], ["Take management interfaces off the internet.", "General good practice"], ["Replace secrets kept in code and integrations, then use managed identities.", "General good practice"], ["Ask suppliers which review, loyalty, analytics and ID-check platforms touch your customers. Supplier breaches are among the most common reports on this map.", "General good practice"], ["List the third-party scripts on your checkout and lock them with integrity hashes.", "General good practice"], ["Name one person responsible for AI-enabled attack risk and rehearse containing an incident within minutes.", "General good practice"], ["Check offline backups before you need them. Flaws on CISA's list tagged ransomware are the first to fix.", "General good practice"]];
  var wc = cardE("What to do this week", "", '<ul class="l todo">' + todo.map(function (t, i) { return '<li><button class="todob" data-pop="' + pk(function () { return '<h3 class="rt">' + esc(t[0].split(". ")[0]) + '</h3><p class="sum">' + esc(t[0]) + '</p><p class="ms">Source: ' + esc(t[1]) + ". General guidance for any organisation. Follow your own vendors' advisories for exact steps.</p>"; }) + '">' + esc(t[0]) + '</button> <span class="c na">' + esc(t[1]) + "</span></li>"; }).join("") + "</ul>", "General guidance for any organisation. Follow your own vendors' advisories for exact steps.");
  return '<div class="ewf"><div class="mini2" style="margin:0 0 8px">Narrow the warning</div><div class="filters">' + filt + '</div></div><div class="ewgrid">' + lc + rc + xc + ec + gc + wc + '</div>';
}
function methodPop() {
  return '<h3 class="rt">How the threat level is worked out</h3><p class="sum">It is a plain rule, written here so anyone can check it. It describes what is happening now. It does not predict anything.</p><ol class="l"><li>Take the ransomware claims posted in the last 7 days.</li><li>Compare them with the usual week, which is the last 30 days divided by 4.29.</li><li>Under 80 percent of the usual week is Normal (level 1). 80 to 125 percent is Elevated (2). 125 to 200 percent is High (3). Over 200 percent is Severe (4).</li><li>If an agency advisory was published in the last 7 days, add one step, up to a maximum of Severe.</li><li>Fewer than 30 claims in 90 days: show "Not enough data" instead of a level.</li></ol><p class="ms">Advisories used: those listed in the Official warnings signal, from the agency feeds KRYPTIK reads. They count for every place.</p><p class="clm"><b>Weak points, said plainly</b>Claims are posts by criminals, not confirmed breaches. The rule is KRYPTIK\'s own and has not been tested for accuracy. If you want only confirmed signals, the live page can show the signals without a level.</p>';
}
function A(u, l) { return aLink(u, l); }
var GEN = "";
function updatesCard() {
  var rows = [["Ransomware claim counts", A("https://www.ransomware.live", "ransomware.live"), "Once a day. Totals only, no victim names", GEN], ["Flaws exploited now", A("https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "CISA Known Exploited Vulnerabilities"), "Every hour. CISA adds a flaw only when it confirms attacks", GEN], ["Chance a flaw is exploited", A("https://www.first.org/epss", "FIRST EPSS"), "Scores are published daily and read on the hourly build", GEN], ["Official warnings", "CISA, UK NCSC, CERT-EU, Canadian Cyber Centre, JPCERT feeds", "Checked every 5 minutes. Each warning keeps its link", GEN], ["Reports and disclosures", "News, regulators, company notices", "News job every 5 minutes, hourly build. Each report keeps its source link", GEN]];
  return cardE("How this page updates itself", "", '<table class="t"><tr><th>Signal</th><th>Source</th><th>How often</th><th>Last read</th></tr>' + rows.map(function (r) { return "<tr><td>" + esc(r[0]) + "</td><td>" + r[1] + "</td><td>" + esc(r[2]) + "</td><td>" + esc(r[3]) + "</td></tr>"; }).join("") + '</table><div class="mini2">The rules that keep it honest</div><ul class="l"><li>Every number links to its source and shows when it was last read.</li><li>A report with no source link is not published.</li><li>If a source is down, its card keeps the last good value and says how old it is. Nothing is filled in by hand.</li><li>Claims by criminals are always labelled as claims, never as confirmed.</li><li>No part of KRYPTIK uses AI. All of it runs as a scheduled job on GitHub, with no server.</li></ul>', "All reads run on a schedule in GitHub. The times above are when each was last read.");
}
function predictCard() {
  var d = DATA.rw.daily, avg = d.slice(-14).reduce(function (a, b) { return a + b; }, 0) / 14 * 7;
  return cardE("Can we predict attacks? The honest answer", "", '<div class="clm" style="border-color:#7db3ff;background:rgba(63,140,255,.07)"><b style="color:#7db3ff">Short answer</b>We can warn about what is happening now, and about which flaws are most likely to be attacked. We cannot honestly say who will be hit next. Recommendation: do not predict targets.</div><div class="mini2">What the research and tools show</div><ul class="l"><li><b>Which flaws get exploited: possible, with limits.</b> FIRST\'s EPSS gives every flaw a daily 30-day probability, free by API and CSV (' + A("https://www.first.org/epss", "FIRST") + "). FIRST says it is not a complete risk score, and only about 2.5 to 3 percent of flaws see exploitation in a month (" + A("https://www.first.org/epss/faq", "FAQ") + "). NIST says its values are known to be inaccurate for flaws already seen exploited (" + A("https://nvlpubs.nist.gov/nistpubs/cswp/nist.cswp.41.pdf", "NIST") + ').</li><li><b>How many ransomware claims next week: roughly.</b> A 2025 study had about 26 percent error for all ransomware, but 33 to 83 percent for single sectors (' + A("https://www.mdpi.com/2624-800X/5/3/61", "study") + "). KRYPTIK's own test: a 14-day average predicted each next week with about 27 percent error over the last 60 days.</li><li><b>Which sector or organisation is next: not reliably.</b> KRYPTIK's backtest on 251 Australian incidents picked the right top 3 sectors 36 percent of the time against 25 percent by chance. Always saying Retail scored 45 percent.</li><li><b>Defences hide the pattern.</b> A 2020 paper found the attacks that get through are harder to predict than the ones that are blocked (" + A("https://dl.acm.org/doi/10.1145/3366424.3385774", "paper") + ').</li><li><b>Even specialists struggle.</b> CTI Forecast publishes its own accuracy for predicting which flaws reach CISA\'s list within a month: AUC 0.76, against 0.73 for just counting mentions and 0.54 for EPSS alone, on 12 weeks with wide error bars (' + A("https://ctiforecast.com/en/performance", "results") + ').</li></ul><div class="mini2">What we would build with</div><p class="ms" style="margin-top:0">Python in the hourly GitHub job, no server. FIRST EPSS API and CSV, CISA KEV, ransomware.live totals. A plain average is the baseline any fancier model must beat, and a model is only shown if its backtest is on the page. Commercial vendors sell scores and forecasts. I could not check their accuracy claims, so they are not listed.</p><div class="mini2">Optional, only if you approve</div><p class="ms" style="margin-top:0">A world-only weekly outlook: about <b style="color:var(--ink)">' + fmt(Math.round(avg)) + "</b> ransomware claims in the next 7 days, give or take 27 percent (" + fmt(Math.round(avg * 0.73)) + " to " + fmt(Math.round(avg * 1.27)) + "). It would always show its error. It would never name a target.</p>", "Recommendation: ship Early warning with confirmed signals and EPSS only. Add the weekly outlook later if you want it.");
}
function sevWord(x) { return x >= 9 ? "Critical" : x >= 7 ? "High" : x >= 4 ? "Medium" : "Low"; }
function lnk(u) { if (!/^https?:\/\//.test(u)) return ""; var h = u; try { h = new URL(u).hostname; } catch (e) { } return '<a href="' + esc(u) + '" target="_blank" rel="noopener noreferrer">' + esc(h) + "</a>"; }
function cveHtml(id) {
  var e = DATA.epss.filter(function (x) { return x.cve === id; })[0] || {}, d = DATA.cve[id] || {}, pct = d.pct != null ? d.pct : 0, pub = d.pub ? new Date(d.pub) : null, days = pub ? Math.round((NOW - pub) / 864e5) : null, desc = String(d.desc || "No description in the sample.").replace(/\s+/g, " ").slice(0, 700);
  var why = ['FIRST\'s EPSS model gives it a <b>' + Math.round((d.epss || e.epss || 0) * 100) + " percent</b> chance of being exploited in the next 30 days. That is higher than " + (Math.floor(pct * 1000) / 10) + " percent of all flaws it scores."];
  if (d.cvss) why.push("Severity score " + d.cvss[0] + " (" + sevWord(d.cvss[0]) + "). A high score alone does not mean it is being attacked.");
  if (days != null) why.push("Published " + days + " days ago. Most exploitation follows within weeks of a flaw going public.");
  if ((d.cwe || []).length) why.push("Weakness type: " + d.cwe.map(function (c) { return /^CWE-\d+$/.test(c) ? '<a href="https://cwe.mitre.org/data/definitions/' + c.slice(4) + '.html" target="_blank" rel="noopener noreferrer">' + esc(c) + "</a>" : esc(c); }).join(", ") + ".");
  why.push("It is <b>not on CISA's exploited list</b>, so no exploitation is confirmed. EPSS is a probability, not proof.");
  return '<h3 class="rt">' + esc(id) + '</h3><div><span class="c cl">Not on CISA\'s exploited list</span><span class="c na">EPSS ' + Math.round((d.epss || e.epss || 0) * 100) + '%</span>' + (d.cvss ? '<span class="c na">Severity ' + d.cvss[0] + " " + sevWord(d.cvss[0]) + "</span>" : "") + '</div><div class="gl"><div class="w2"><i>Product in the advisory</i><b>' + esc((d.prod || []).join(", ") || "See the advisory") + "</b></div></div>" + sec("What it is", esc(desc)) + '<div class="sx"><i>Why it ranks high</i><ul class="l">' + why.map(function (w) { return "<li>" + w + "</li>"; }).join("") + '</ul></div><div class="sx"><i>What to do, in general</i><ol class="l"><li>Find out whether you run it. Check your software list or scan for the product and version in the advisory.</li><li>Apply the vendor\'s fix or update. The advisory links are below.</li><li>If you cannot patch yet, take it off the internet or limit access to a VPN or allow list, apply the vendor\'s workaround, and watch the product\'s logs for odd requests.</li><li>After patching, if it faced the internet, check for signs it was used before you fixed it.</li></ol><p class="ms">This is general guidance. Follow the vendor\'s advisory for exact steps.</p></div><div class="sx"><i>Read more</i><p>' + [lnk("https://nvd.nist.gov/vuln/detail/" + id), lnk("https://api.first.org/data/v1/epss?cve=" + id)].concat((d.refs || []).slice(0, 4).map(lnk)).filter(Boolean).join(" . ") + "</p></div>";
}
function kevHtml(id) {
  var k = DATA.kev.filter(function (x) { return x.id === id; })[0]; if (!k) return "";
  return '<h3 class="rt">' + esc(k.id) + '</h3><div><span class="c cl">Exploited now, on CISA\'s list</span>' + (k.ransom ? '<span class="c na">Used in ransomware</span>' : "") + '</div><div class="gl"><div><i>Product</i><b>' + esc(k.vendor + " " + k.product) + "</b></div><div><i>Added to the list</i><b>" + esc(k.added) + "</b></div><div><i>Federal deadline</i><b>" + esc(k.due) + "</b></div><div><i>EPSS</i><b>" + Math.round((k.epss || 0) * 100) + " percent</b></div></div>" + sec("What it is", esc(k.desc || k.name)) + '<div class="sx srcl"><i>Check it yourself</i><ul class="l"><li>' + aLink("https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "CISA exploited vulnerabilities list") + "</li><li>" + aLink("https://nvd.nist.gov/vuln/detail/" + k.id, "NVD entry") + "</li>" + (k.notes ? "<li>" + aLink(k.notes, "Vendor advisory") + "</li>" : "") + '</ul></div><div class="sx"><i>What to do</i><ol class="l">' + (k.steps || []).map(function (x) { return "<li>" + esc(x) + "</li>"; }).join("") + "</ol></div>";
}
function sparkFor(canvas, pred) {
  var days = {}; DATA.au.forEach(function (i) { if (i.month >= 10 && (!pred || pred(i))) { var k = i.month * 100 + i.day; days[k] = (days[k] || 0) + 1; } });
  var keys = []; for (var m = 10; m <= 12; m++) for (var dd = 1; dd <= (m === 12 ? 27 : m === 11 ? 30 : 31); dd++) keys.push(m * 100 + dd);
  var vals = keys.map(function (k) { return days[k] || 0; }), mx = Math.max.apply(null, vals.concat([1])), r = canvas.getBoundingClientRect(), ctx = canvas.getContext("2d"); canvas.width = r.width * DPR; canvas.height = r.height * DPR; ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
  var w = r.width / keys.length; vals.forEach(function (v, i) { var h = v / mx * (r.height - 24); ctx.fillStyle = v > mx * 0.6 ? "#ff2e3f" : "#7a1220"; ctx.fillRect(i * w + 1, r.height - 16 - h, w - 2, Math.max(1, h)); });
  [[1203, "3 Dec"], [1210, "10 Dec"], [1225, "25 Dec"]].forEach(function (mk) { var i = keys.indexOf(mk[0]); ctx.fillStyle = "#ffb347"; ctx.fillRect(i * w + w / 2, 4, 1, r.height - 16); ctx.font = "11px Barlow,sans-serif"; var right = i > keys.length - 9; ctx.textAlign = right ? "right" : "left"; ctx.fillStyle = "#ffb347"; ctx.fillText(mk[1], i * w + w / 2 + (right ? -4 : 4), 12); });
}
function fmtD(d) { return d.getDate() + " " + Object.keys(MON)[d.getMonth()]; }
function chartDraw(cv, hi) {
  var o = cv._o, r = cv.getBoundingClientRect(), ctx = cv.getContext("2d"); if (cv._w !== r.width) { cv.width = r.width * DPR; cv.height = r.height * DPR; cv._w = r.width; }
  ctx.setTransform(DPR, 0, 0, DPR, 0, 0); ctx.clearRect(0, 0, r.width, r.height);
  var vals = o.vals, mx = Math.max.apply(null, vals.concat([1])), w = r.width / vals.length, H = r.height;
  vals.forEach(function (v, i) { var h = v / mx * (H - 34); ctx.fillStyle = i === hi ? "#ffd0d4" : v > mx * 0.75 ? "#ff2e3f" : "#7a1220"; ctx.fillRect(i * w + 1, H - 18 - h, Math.max(1, w - 2), Math.max(1, h)); });
  ctx.font = "11px Barlow,sans-serif"; (o.marks || []).forEach(function (mk) { var i = mk[0]; ctx.fillStyle = "#ffb347"; ctx.fillRect(i * w + w / 2, 14, 1, H - 32); var right = i > vals.length - 9; ctx.textAlign = right ? "right" : "left"; ctx.fillText(mk[1], i * w + w / 2 + (right ? -4 : 4), 22); });
  ctx.fillStyle = "#a58f96"; ctx.textAlign = "left"; ctx.fillText(fmtD(o.d0), 0, H - 4); ctx.fillText("peak " + fmt(mx) + " a day", 0, 11); ctx.textAlign = "right"; ctx.fillText(fmtD(new Date(o.d0.getTime() + (vals.length - 1) * 864e5)), r.width, H - 4);
}
function dailyChart(cv, vals) { if (!cv) return; cv._o = { vals: vals, d0: new Date(NOW.getTime() - (vals.length - 1) * 864e5), unit: "ransomware claims" }; chartDraw(cv, -1); }
function reportsChart(cv) {
  if (!cv) return; var n = 60, d0 = new Date(NOW.getTime() - (n - 1) * 864e5), vals = new Array(n).fill(0), by = [];
  d0.setHours(0, 0, 0, 0);
  K.RA.forEach(function (r) { var pd = parseD(r.date); if (!pd) return; var k = Math.round((pd - d0) / 864e5); if (k >= 0 && k < n) { vals[k]++; by.push([k, r]); } });
  cv._o = { vals: vals, d0: d0, unit: "reports", click: function (i) {
    var os = by.filter(function (x) { return x[0] === i; }).map(function (x) { return x[1]; }), d = new Date(d0.getTime() + i * 864e5);
    return os.length ? '<h3 class="rt">' + fmtD(d) + "</h3>" + execRecs(os) + '<div class="cgrid">' + recList(os) + "</div>" : "";
  } }; chartDraw(cv, -1);
}
document.addEventListener("mousemove", function (ev) {
  var cv = ev.target.closest && ev.target.closest("canvas.ch"), tip = $("#tip"); if (!cv || !cv._o) return;
  var o = cv._o, r = cv.getBoundingClientRect(), i = Math.max(0, Math.min(o.vals.length - 1, Math.floor((ev.clientX - r.left) / (r.width / o.vals.length)))), d = new Date(o.d0.getTime() + i * 864e5);
  if (CHV !== cv || cv._hi !== i) { CHV = cv; cv._hi = i; chartDraw(cv, i); }
  tip.hidden = false; tip.style.left = ev.clientX + 14 + "px"; tip.style.top = ev.clientY + 14 + "px"; tip.innerHTML = "<b>" + fmtD(d) + "</b><br>" + fmt(o.vals[i]) + " " + o.unit + (o.extra ? "<br><span style='color:var(--dim)'>" + esc(o.extra(i)) + "</span>" : "") + (o.click && o.vals[i] ? "<br><span style='color:var(--dim)'>Click to read them</span>" : ""); cv.style.cursor = o.click ? "pointer" : "crosshair";
});
document.addEventListener("mouseout", function (ev) { var cv = ev.target.closest && ev.target.closest("canvas.ch"); if (cv && cv._o && !(ev.relatedTarget && cv.contains(ev.relatedTarget))) { $("#tip").hidden = true; cv._hi = -1; chartDraw(cv, -1); CHV = null; } });

/* ---------- circle view: who targets whom, countries around a ring ---------- */
var circSel = null;
function circle() {
  var el = $("#flow"); if (!el) return; var W = 1080, H = 480, cx = W / 2, cy = H / 2 + 6, R = 178, f = F.war, arcs = K.A.filter(function (a) { return okArc(a, f); }), nodes = {}, E = {};
  function nd(id, label) { return nodes[id] || (nodes[id] = { id: id, label: label, v: 0 }); }
  arcs.forEach(function (a) { var s = a.u ? 0 : a.f, so = nd(s, a.u ? "Source not reported" : NAME[a.f]), ta = nd(a.t, NAME[a.t]); so.v++; ta.v++; var k = s + "|" + a.t, e = E[k] || (E[k] = { s: so, t: ta, n: 0, cl: 0, u: !!a.u, arcs: [] }); e.n++; if (a.st === "cl") e.cl++; e.arcs.push(a); });
  var ns = Object.keys(nodes).map(function (k) { return nodes[k]; }).sort(function (a, b) { return (a.id === 0) - (b.id === 0) || b.v - a.v; }); var n = ns.length || 1;
  ns.forEach(function (o, i) { o.a = -Math.PI / 2 + i * 2 * Math.PI / n; o.x = cx + R * Math.cos(o.a); o.y = cy + R * Math.sin(o.a); });
  var sel = circSel ? circSel.arcs : null, svg = '<svg viewBox="0 0 ' + W + " " + H + '" width="100%" role="img" aria-label="Ring of countries with lines from source to target"><circle cx="' + cx + '" cy="' + cy + '" r="' + R + '" fill="none" stroke="rgba(255,46,63,.18)"/>';
  Object.keys(E).forEach(function (k) { var e = E[k], qx = cx + ((e.s.x + e.t.x) / 2 - cx) * 0.18, qy = cy + ((e.s.y + e.t.y) / 2 - cy) * 0.18, on = !sel || e.arcs.some(function (a) { return sel.indexOf(a) >= 0; }), col = e.u ? "#e9d8dc" : e.cl === e.n ? "#ffb347" : "#ff2e3f", ang = Math.atan2(e.t.y - qy, e.t.x - qx), ax = e.t.x - 9 * Math.cos(ang), ay = e.t.y - 9 * Math.sin(ang);
    svg += '<g class="cch" data-ce="' + k + '" style="cursor:pointer" opacity="' + (on ? 1 : 0.12) + '"><path d="M' + e.s.x + "," + e.s.y + " Q" + qx + "," + qy + " " + ax + "," + ay + '" fill="none" stroke="' + col + '" stroke-width="' + (2 + e.n * 1.5) + '" stroke-linecap="round"' + (e.u ? ' stroke-dasharray="2 6"' : e.cl === e.n ? ' stroke-dasharray="8 5"' : "") + ' stroke-opacity=".85"/><path d="M' + e.t.x + "," + e.t.y + " L" + (e.t.x - 12 * Math.cos(ang - 0.4)) + "," + (e.t.y - 12 * Math.sin(ang - 0.4)) + " L" + (e.t.x - 12 * Math.cos(ang + 0.4)) + "," + (e.t.y - 12 * Math.sin(ang + 0.4)) + 'Z" fill="' + col + '"/><path d="M' + e.s.x + "," + e.s.y + " Q" + qx + "," + qy + " " + e.t.x + "," + e.t.y + '" fill="none" stroke="transparent" stroke-width="16"/></g>'; });
  ns.forEach(function (o) {
    var on = !sel || arcs.some(function (a) { return sel.indexOf(a) >= 0 && ((o.id === 0 ? a.u : a.f === o.id) || a.t === o.id); }), right = Math.cos(o.a) >= 0, lx = cx + (R + 26) * Math.cos(o.a), ly = cy + (R + 26) * Math.sin(o.a);
    svg += '<g class="cn" data-cn="' + o.id + '" style="cursor:pointer" opacity="' + (on ? 1 : 0.25) + '">' + (o.id === 0 ? '<g transform="translate(' + o.x + ',' + o.y + ') scale(1)">' + IMP_SVG + '</g>' : '<circle cx="' + o.x + '" cy="' + o.y + '" r="' + (7 + Math.min(8, o.v * 1.2)) + '" fill="#1a0a10" stroke="#f3e9ec" stroke-width="2"/>') + '<text x="' + lx + '" y="' + (ly + 4) + '" text-anchor="' + (Math.abs(Math.cos(o.a)) < 0.2 ? "middle" : right ? "start" : "end") + '" font-size="13" font-weight="600" fill="#f3e9ec">' + esc(o.label) + "</text></g>";
  });
  var tg = {}, sc2 = {}; arcs.forEach(function (a) { tg[NAME[a.t]] = (tg[NAME[a.t]] || 0) + 1; var s = a.u ? "Source not reported" : NAME[a.f]; sc2[s] = (sc2[s] || 0) + 1; });
  function top3(o) { return Object.keys(o).sort(function (a, b) { return o[b] - o[a]; }).slice(0, 4); }
  svg += '<g font-size="13" fill="#f3e9ec"><text x="10" y="40" font-size="11" fill="#a58f96" letter-spacing="1.5">MOST TARGETED</text>' + top3(tg).map(function (k, i) { return '<text x="10" y="' + (64 + i * 22) + '">' + esc(k) + ' <tspan fill="#ff5f8a">' + tg[k] + "</tspan></text>"; }).join("") + '<text x="' + (W - 10) + '" y="40" text-anchor="end" font-size="11" fill="#a58f96" letter-spacing="1.5">MOST ACTIVE SOURCES</text>' + top3(sc2).map(function (k, i) { return '<text x="' + (W - 10) + '" y="' + (64 + i * 22) + '" text-anchor="end">' + esc(k) + ' <tspan fill="#ff5f8a">' + sc2[k] + "</tspan></text>"; }).join("") + "</g>";
  el.innerHTML = svg + "</svg>"; el._E = E;
}
function drawConnect() { if (flowView === "flow") flow(); else circle(); }

/* ---------- flow diagram: who, how, which industry, where ---------- */
function flow() {
  var el = $("#flow"); if (!el) return; var W = 1080, H = 440, nw = 12, gap = 8, xs = [0, 340, 680, W - nw], C = [{}, {}, {}, {}];
  K.OPS.forEach(function (o, i) { for (var c = 0; c < 4; c++) { var n = C[c][o[c]] || (C[c][o[c]] = { c: c, label: o[c], v: 0, ops: [] }); n.v++; n.ops.push(i); } });
  var ks = []; C.forEach(function (col, c) { var arr = Object.keys(col).map(function (k) { return col[k]; }).sort(function (a, b) { return b.v - a.v; }); C[c] = arr; ks.push((H - gap * (arr.length - 1)) / arr.reduce(function (s, n) { return s + n.v; }, 0)); });
  var kk = Math.min.apply(null, ks), by = {};
  C.forEach(function (arr, c) { var y = 0; arr.forEach(function (n) { n.y = y; n.h = n.v * kk; y += n.h + gap; n.out = 0; n.in = 0; by[c + "|" + n.label] = n; }); });
  var links = {}; K.OPS.forEach(function (o, i) { for (var c = 0; c < 3; c++) { var key = c + "|" + o[c] + "|" + o[c + 1], l = links[key] || (links[key] = { c: c, a: by[c + "|" + o[c]], b: by[(c + 1) + "|" + o[c + 1]], v: 0, ops: [], cl: 0 }); l.v++; l.ops.push(i); if (o[4]) l.cl++; } });
  var L = Object.keys(links).map(function (k) { return links[k]; });
  L.sort(function (p, q) { return p.b.y - q.b.y; }); L.forEach(function (l) { l.ya = l.a.y + l.a.out; l.a.out += l.v * kk; });
  L.sort(function (p, q) { return p.a.y - q.a.y; }); L.forEach(function (l) { l.yb = l.b.y + l.b.in; l.b.in += l.v * kk; });
  var set = flowSel ? flowSel.ops.reduce(function (s, i) { s[i] = 1; return s; }, {}) : null, svg = '<svg viewBox="-4 0 ' + (W + 8) + " " + H + '" width="100%" role="img" aria-label="Flow from actors to techniques to industries to targets">';
  L.forEach(function (l) { var x0 = xs[l.c] + nw, x1 = xs[l.c + 1], xm = (x0 + x1) / 2, w = Math.max(2, l.v * kk), y0 = l.ya + w / 2, y1 = l.yb + w / 2, on = !set || l.ops.some(function (i) { return set[i]; }); svg += '<path class="fl2" data-ops="' + l.ops.join(",") + '" data-lab="' + esc(l.a.label + " to " + l.b.label) + '" d="M' + x0 + "," + y0 + " C" + xm + "," + y0 + " " + xm + "," + y1 + " " + x1 + "," + y1 + '" fill="none" stroke="' + (l.cl === l.v ? "#ffb347" : "#ff2e3f") + '" stroke-width="' + w + '" stroke-opacity="' + (on ? (set ? 0.6 : 0.3) : 0.05) + '"/>'; });
  C.forEach(function (arr, c) { arr.forEach(function (n) { var on = !set || n.ops.some(function (i) { return set[i]; }), right = c < 3; svg += '<g class="fn" data-c="' + c + '" data-l="' + esc(n.label) + '" style="cursor:pointer" opacity="' + (on ? 1 : 0.25) + '"><rect x="' + xs[c] + '" y="' + n.y + '" width="' + nw + '" height="' + Math.max(3, n.h) + '" rx="2" fill="' + ["#ff2e3f", "#3f8cff", "#ffb347", "#f3e9ec"][c] + '"/><text x="' + (right ? xs[c] + nw + 8 : xs[c] - 8) + '" y="' + (n.y + Math.max(3, n.h) / 2 + 4) + '" text-anchor="' + (right ? "start" : "end") + '" font-size="12.5" fill="#f3e9ec">' + esc(n.label) + "</text></g>"; }); });
  el.innerHTML = '<div class="fcols"><span>Who</span><span>How</span><span>Which industry</span><span>Where</span></div>' + svg + "</svg>"; el._C = C;
}

/* ---------- boot and events ---------- */

var TABS = [["map", "Map"], ["ai", "AI-agent attacks"], ["war", "Cyber war"], ["out", "Early warning"]];
function render() {
  if (M) { M.destroy(); M = null; }
  POP = {}; popN = 0;
  $("#tabs").innerHTML = TABS.map(function (t) { return '<button role="tab" data-t="' + t[0] + '" aria-selected="' + (cur === t[0]) + '">' + t[1] + "</button>"; }).join("");
  $("#filters").innerHTML = cur === "map" || cur === "war" ? filtersHtml() : "";
  $("#view").innerHTML = { map: mapView, ai: aiView, war: warView, out: outView }[cur]();
  if (cur === "map" || cur === "war") { newMap(); var b = REG[fcur().region]; if (b && M) M.focus(b); }
  if (cur === "map") { reportsChart($("#spk")); dailyChart($("#spw"), DATA.rw.daily); }
  if (cur === "war") drawConnect();
  if (cur === "out") { var cv = $("#sp3"); if (cv) sparkFor(cv, function (i) { return (EW.ind === "All" || i.sec === IND2SEC[EW.ind]) && (EW.tech === "All" || groupOf(i.typ) === EW.tech); }); dailyChart($("#sp4"), DATA.rw.daily); }
  paintRail();
}
function newMap() {
  var war = cur === "war", f = fcur(), arcs = (war ? K.A : K.A.filter(function (a) { return inLayer(a.kinds); })).filter(function (a) { return okArc(a, f); }), counts = layerCounts(), vr = visRecs(), dots = war ? null : Object.keys(counts).map(Number).filter(function (id) { return vr.some(function (r) { return r.cc === id; }); });
  M = new Map2($("#mc"), { counts: war ? null : counts, unit: layer === "ransom" ? "ransomware claims" : layer === "mal" ? "botnet servers" : layer === "ddos" && hasRadar() ? "percent of DDoS attacks" : "reports", arcs: arcs, dots: dots, sel: war ? 0 : selC,
    onSelect: function (id) { if (war) return; if (!NAME[id] && !counts[id]) return; selC = id; rec = null; M.sel = id; M.arcSel = null; indF = "All"; paintDock(); var dk2 = $("#dock"); if (dk2) dk2.scrollIntoView({ behavior: RM ? "auto" : "smooth", block: "start" }); },
    onArc: function (a) { M.arcSel = a; openPop(arcHtml(a), false); } });
  M.names = {}; GEO.forEach(function (g) { M.names[g.id] = g.name; });
}
document.addEventListener("change", function (ev) {
  var s = ev.target.closest("[data-f]"), e = ev.target.closest("[data-e]"), a = ev.target.closest("[data-a]");
  if (s) { fcur()[s.dataset.f] = s.value; rec = null; render(); }
  if (e) { EW[e.dataset.e] = e.value; render(); }
  if (a) { AF[a.dataset.a] = a.value; AF.n = 36; render(); }
});
document.addEventListener("input", function (ev) { var q = ev.target.closest("[data-aq]"); if (q) { AF.q = q.value; AF.n = 36; $("#deckbox").innerHTML = deckHtml(); } });
document.addEventListener("click", function (ev) {
  var T = ev.target; function c(q) { return T.closest(q); }
  var t = c("[data-t]"), ly = c("[data-layer]"), rc = c("[data-rec]"), bk = c("[data-back]"), ind = c("[data-ind]"), dk = c("[data-deck]"), ar = c("[data-arc]"), fn = c(".fn"), fl = c(".fl2"), fv = c("[data-fv]"), cn = c(".cn"), cch = c(".cch"), cv = c("[data-cve]"), kv = c("[data-kev]"), cc = c("[data-cc]"), pp = c("[data-pop]"), ew = c("[data-ew]"), pb = c("[data-pback]"), auf = c("[data-auf]"), chv = c("canvas.ch"), dopen = $("#dlg").open;
  if (t) { cur = t.dataset.t; rec = null; flowSel = null; circSel = null; render(); return; }
  if (pb) { $("#dlgbody").innerHTML = HIST.pop(); return; }
  if (pp) { var fnp = POP[pp.dataset.pop]; if (fnp) openPop(fnp(), dopen); return; }
  if (auf) { var kk = auf.dataset.auf.split("|"), inAu = dopen && $("#dlgbody").querySelector(".fchips [data-auf]"); if (kk[0] === "open") AUF = { st: "All", sec: "All" }; else if (kk[0] === "sec") { AUF.sec = kk[1]; if (!inAu) AUF.st = "All"; } else AUF[kk[0]] = kk[1]; openPop(auPopHtml(), dopen && !inAu); return; }
  if (ew) { var e2 = ew.dataset.ew.split("|"); EW[e2[0]] = e2[1]; $("#dlg").close(); render(); return; }
  if (chv) { var o = chv._o; if (o && o.click) { var r0 = chv.getBoundingClientRect(), ci = Math.floor((ev.clientX - r0.left) / (r0.width / o.vals.length)), hh = o.click(ci); if (hh) openPop(hh, false); } return; }
  if (cv) { openPop(cveHtml(cv.dataset.cve), dopen); return; }
  if (kv) { openPop(kevHtml(kv.dataset.kev), dopen); return; }
  if (ly) { layer = ly.dataset.layer; rec = null; selC = null; if (dopen) $("#dlg").close(); render(); return; }
  if (cc) { selC = +cc.dataset.cc; if (M) { M.sel = selC; M.draw(); } indF = "All"; paintDock(); var dk3 = $("#dock"); if (dk3) dk3.scrollIntoView({ behavior: RM ? "auto" : "smooth", block: "start" }); return; }
  if (bk) { if (cur === "map") { selC = null; if (M) { M.sel = 0; M.draw(); } } else { rec = null; if (M) M.arcSel = null; flowSel = null; circSel = null; if ($("#flow")) drawConnect(); } paintDock(); return; }
  if (rc) { var r = recById(rc.dataset.rec); if (!r) return; openPop(recHtml(r), dopen); return; }
  if (ind) { indF = ind.dataset.ind; paintDock(); return; }
  if (ev.target.closest("[data-more]")) { AF.n += 36; $("#deckbox").innerHTML = deckHtml(); return; }
  if (dk) { openDeck(dk.dataset.deck); return; }
  if (ar) { var a = K.A.filter(function (x) { return x.id === ar.dataset.arc; })[0]; if (M) M.arcSel = a; openPop(arcHtml(a), dopen); return; }
  if (fv) { flowView = fv.dataset.fv; flowSel = null; circSel = null; rec = null; render(); return; }
  if (fn) { var nd = $("#flow")._C[+fn.dataset.c].filter(function (n) { return n.label === fn.dataset.l; })[0]; flowSel = { ops: nd.ops, label: nd.label }; rec = { flow: flowSel }; flow(); paintDock(); return; }
  if (fl) { flowSel = { ops: fl.dataset.ops.split(",").map(Number), label: fl.dataset.lab }; rec = { flow: flowSel }; flow(); paintDock(); return; }
  if (cn) { var id = +cn.dataset.cn, as = K.A.filter(function (a) { return okArc(a, F.war) && ((id === 0 ? a.u : a.f === id) || a.t === id); }); circSel = { arcs: as, label: id === 0 ? "Source not reported" : NAME[id] }; rec = { circ: circSel }; circle(); paintDock(); return; }
  if (cch) { var e = $("#flow")._E[cch.dataset.ce]; circSel = { arcs: e.arcs, label: e.s.label + " to " + e.t.label }; if (e.arcs.length === 1) { openPop(arcHtml(e.arcs[0]), dopen); return; } rec = { circ: circSel }; circle(); paintDock(); return; }
  if (T.id === "zi" && M) M.zoomAt(M.W / 2, M.H / 2, 1.5); if (T.id === "zo" && M) M.zoomAt(M.W / 2, M.H / 2, 0.67); if (T.id === "zr" && M) { M.fit(); M.draw(); }
  if (T.id === "dlg") T.close(); if (c("[data-close]")) $("#dlg").close();
});
$("#dlg").addEventListener("close", function () { HIST = []; });
Promise.all([fetch("assets/world-50m.json").then(function (r) { return r.json(); }), fetch("data/threatmap.json", { cache: "no-cache" }).then(function (r) { return r.json(); }), fetch("data/kev.json").then(function (r) { return r.json(); })]).then(function (r) {
  var tm = r[1]; GEO = decode(r[0], "countries"); DATA.au = []; DATA.kev = r[2]; DATA.rw = tm.ransom && tm.ransom.c90 ? tm.ransom : EMPTY_RW; canonRw(DATA.rw); if (!DATA.rw.daily || !DATA.rw.daily.length) DATA.rw.daily = new Array(60).fill(0);
  DATA.feo = []; DATA.ddos = tm.ddos || {}; DATA.hibp = []; DATA.status = tm.status || []; DATA.outages = tm.outages || []; DATA.adv = tm.advisories || []; DATA.epss = (tm.epss || []).map(function (x) { return { cve: x.cve, epss: +x.epss }; }); DATA.cve = {}; (tm.epss || []).forEach(function (x) { DATA.cve[x.cve] = x; });
  GEN = String(tm.generated || "").slice(0, 16).replace("T", " ") + " UTC";
  var vc = {}; DATA.kev.forEach(function (k) { vc[k.vendor] = (vc[k.vendor] || 0) + 1; }); DATA.vendors = Object.keys(vc).filter(function (v) { return vc[v] >= 25; }).sort(function (a, b) { return vc[b] - vc[a]; });
  GEO.forEach(function (g) {
    if (g.id === 10) return; if (!NAME[g.id]) NAME[g.id] = g.name;
    if (!CT[g.id]) { var best = null, bn = 0; g.polys.forEach(function (rings) { var r0 = rings[0]; if (r0 && r0.length > bn) { bn = r0.length; best = r0; } }); if (best) { var sx = 0, sy = 0, lo0 = best[0][0]; best.forEach(function (pt) { var lo = pt[0]; if (lo - lo0 > 180) lo -= 360; else if (lo - lo0 < -180) lo += 360; sx += lo; sy += pt[1]; }); var l2 = sx / best.length; if (l2 > 180) l2 -= 360; if (l2 < -180) l2 += 360; CT[g.id] = [l2, sy / best.length]; } }
  });
  var vc = {}; DATA.kev.forEach(function (k) { vc[k.vendor] = (vc[k.vendor] || 0) + 1; }); DATA.vendors = Object.keys(vc).filter(function (v) { return vc[v] >= 25; }).sort(function (a, b) { return vc[b] - vc[a]; });
  GEO.forEach(function (g) {
    var p = new Path2D();
    g.polys.forEach(function (rings) { rings.forEach(function (ring) {
      var pts = [], off = 0, prev = null; ring.forEach(function (pt) { var lo = pt[0] + off; if (prev !== null && lo - prev > 180) { off -= 360; lo -= 360; } else if (prev !== null && lo - prev < -180) { off += 360; lo += 360; } pts.push([lo, pt[1]]); prev = lo; });
      var mn = Math.min.apply(null, pts.map(function (q) { return q[0]; })), mxx = Math.max.apply(null, pts.map(function (q) { return q[0]; }));
      [0, -360, 360].forEach(function (sh) { if (sh === -360 && mxx <= 180) return; if (sh === 360 && mn >= -180) return; pts.forEach(function (q, i) { var z = proj(q[0] + sh, q[1]); if (i) p.lineTo(z[0], z[1]); else p.moveTo(z[0], z[1]); }); p.closePath(); });
    }); });
    g.path = p;
  });
  K = buildKX(tm);
  OUTLINE = new Path2D(); var a0 = proj(-180, 84), a1 = proj(180, -58); OUTLINE.rect(a0[0], a0[1], a1[0] - a0[0], a1[1] - a0[1]);
  GRAT = new Path2D(); var q; for (var lo = -150; lo <= 150; lo += 30) { q = proj(lo, 84); GRAT.moveTo(q[0], q[1]); q = proj(lo, -58); GRAT.lineTo(q[0], q[1]); } for (var la = -30; la <= 60; la += 30) { q = proj(-180, la); GRAT.moveTo(q[0], q[1]); q = proj(180, la); GRAT.lineTo(q[0], q[1]); }
  render();
});
(function () { var c = $("#bg"), x = c.getContext("2d"), cols, drops; function rs() { c.width = innerWidth; c.height = innerHeight; cols = Math.floor(c.width / 22); drops = []; for (var i = 0; i < cols; i++) drops[i] = Math.random() * c.height / 20; } rs(); addEventListener("resize", rs); var ch = "01<>/{}$#"; function f() { x.fillStyle = "rgba(6,3,6,.12)"; x.fillRect(0, 0, c.width, c.height); x.font = "14px monospace"; for (var i = 0; i < cols; i++) { x.fillStyle = "rgba(255,46,63," + (0.12 + Math.random() * 0.25) + ")"; x.fillText(ch[Math.floor(Math.random() * ch.length)], i * 22, drops[i] * 20); if (drops[i] * 20 > c.height && Math.random() > .975) drops[i] = 0; drops[i]++; } } if (RM) { f(); } else setInterval(f, 90); })();
})();
