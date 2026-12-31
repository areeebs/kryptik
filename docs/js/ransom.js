/* Ransomware.live totals, from KRYPTIK's own data file (docs/data/ransomware.json).
   Only counts are kept. Victim names are never stored. Source: Ransomware.live, https://www.ransomware.live/ */
(function () {
  "use strict";
  var G = window, P = null;
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; }); }
  function load() {
    return P || (P = fetch("data/ransomware.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (d) { return d && d.months && d.months.length ? d : null; }).catch(function () { return null; }));
  }
  function norm(s) { return String(s || "").toLowerCase().replace(/[^a-z0-9]+/g, ""); }
  var credit = '<p class="muted" style="margin:12px 0 0;font-size:12.5px">Source: <a href="https://www.ransomware.live/" target="_blank" rel="noopener noreferrer">Ransomware.live</a>. Counts only. They list claims posted by the groups, which are not always confirmed.</p>';
  function bars(rows, key) {
    var mx = Math.max.apply(null, rows.map(function (r) { return r.count; }).concat([1]));
    return rows.map(function (r) { return '<div class="cbar"><span>' + esc(r[key]) + '</span><i><u style="width:' + (r.count / mx * 100).toFixed(1) + '%"></u></i><b>' + r.count.toLocaleString() + "</b></div>"; }).join("");
  }
  function card(d, o) {
    o = o || {};
    var months = d.months.slice(-6).map(function (m) { return { month: m.month, count: m.count }; });
    return '<div class="card mt"><header><h2>Ransomware activity</h2><span class="muted">' + d.victims.toLocaleString() + " victims listed, " + d.groups.toLocaleString() + ' groups tracked</span></header>' +
      '<div class="grid g2">' + (o.noMonths ? "" : '<div><h4 style="margin:0 0 8px">Victims listed per month</h4>' + bars(months, "month") + "</div>") + '<div><h4 style="margin:0 0 8px">Most active groups, last 6 months</h4>' + bars(d.top_groups, "name") + "</div></div>" +
      '<div class="grid g2" style="margin-top:14px"><div><h4 style="margin:0 0 8px">Sectors hit most</h4>' + bars(d.sectors, "name") + '</div><div><h4 style="margin:0 0 8px">Countries hit most</h4>' + bars(d.countries, "name") + "</div></div>" + credit + "</div>";
  }
  function forActor(a, d) {
    if (!d || !a) return "";
    var names = [a.name].concat(a.aliases || []), hit = null, nm = "";
    for (var i = 0; i < names.length && !hit; i++) { var k = norm(names[i]); Object.keys(d.by_group).forEach(function (g) { if (!hit && norm(g) === k) { hit = d.by_group[g]; nm = g; } }); }
    if (!hit) return "";
    return '<div class="card"><header><h2>Ransomware.live</h2></header><p style="margin:0"><b>' + hit.toLocaleString() + "</b> victims are listed for this group (listed as " + esc(nm) + ').</p><p style="margin:8px 0 0"><a class="btn" target="_blank" rel="noopener noreferrer" href="https://www.ransomware.live/group/' + encodeURIComponent(nm) + '">See the group on Ransomware.live</a></p>' + credit + "</div>";
  }
  G.Ransom = { load: load, card: card, forActor: forActor };
})();
