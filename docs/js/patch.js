/* Patch Tuesday page: Microsoft zero-days, disclosed bugs and what to do. */
(function () {
  "use strict";
  var esc = window.Charts.esc;
  var GENERIC = ["Install this month's Microsoft update on the affected products. Start with internet facing and domain systems.", "If you cannot patch today, apply the mitigation or workaround Microsoft lists on the advisory and note the exception.", "Hunt for signs it was already used against you, using the technique hunts in KRYPTIK, and check the last 30 days of logs.", "Tell your team in plain words which systems are exposed and when each will be fixed."];
  var NOFIX = ["Microsoft lists no fix for this one in the release. Do not wait: reduce exposure now.", "Apply the workaround or mitigation on the advisory, or disable or block the affected feature or port where you can.", "Restrict who can reach the affected service and turn on extra logging and alerts for it.", "Hunt for exploitation now and watch the advisory. A fix usually follows in an out of band update or next month."];
  function row(r, ex) {
    var steps = (r.fix ? GENERIC : NOFIX);
    return '<div class="rule" style="align-items:flex-start"><div style="flex:1 1 100%"><b><a href="' + esc(r.url) + '" target="_blank" rel="noopener noreferrer">' + esc(r.id) + "</a> " + esc(r.title) + "</b> " +
      '<span class="sev ' + (r.fix ? "low" : "critical") + '">' + (r.fix ? "fix available" : "no fix listed") + "</span></div>" +
      '<div class="muted" style="flex:1 1 100%;order:3">' + esc(r.impact || "Vulnerability") + ". " + esc(r.severity || "Unrated") + (r.cvss ? ", CVSS " + r.cvss : "") + (r.kev ? '. <a href="#/vulns/' + esc(r.id) + '">On the CISA exploited list</a>' : "") + "</div>" +
      '<ol style="flex:1 1 100%;order:4;margin:6px 0 0 18px;color:var(--dim)">' + (r.steps && r.steps.length && r.fix ? r.steps : steps).slice(0, 4).map(function (s) { return "<li>" + esc(s) + "</li>"; }).join("") + "</ol></div>";
  }
  function render(ctx) {
    ctx.view.innerHTML = '<div class="ph"><h1>Patch Tuesday</h1><p>Loading Microsoft\'s latest release…</p></div>';
    fetch("data/patchtuesday.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (d) {
      var ne = d.exploited.length, nd = d.disclosed.length, nf = d.exploited.filter(function (r) { return !r.fix; }).length;
      ctx.view.innerHTML = '<div class="ph"><h1>' + esc(d.title) + "</h1><p>Released " + esc(d.date) + ". Microsoft publishes on the second Tuesday of each month, and this page updates within hours.</p></div>" +
        '<div class="card"><div class="det"><div class="big' + (ne ? " bad" : "") + '">' + ne + '<small> exploited</small></div><div style="flex:1;min-width:260px"><b style="font-size:18px">' + nd + " more publicly disclosed, " + d.critical + " rated Critical across the release.</b><div class=\"muted\" style=\"margin-top:6px\">" +
        (nf ? nf + " of the exploited bugs have no fix listed in this release. Act on those first with the steps below." : "Every exploited bug has a fix listed. Patch those first.") + '</div></div><a class="btn" href="' + esc(d.url) + '" target="_blank" rel="noopener noreferrer">Microsoft release notes</a></div></div>' +
        '<div class="card mt"><header><h2>Exploited right now</h2><span class="muted">Microsoft says attackers are already using these</span></header>' + (ne ? d.exploited.map(row).join("") : '<div class="empty">None marked as exploited.</div>') + "</div>" +
        '<div class="card mt"><header><h2>Publicly disclosed</h2><span class="muted">details are public, not yet seen exploited</span></header>' + (nd ? d.disclosed.map(row).join("") : '<div class="empty">None.</div>') + "</div>" +
        '<div class="card mt"><header><h2>If Microsoft has not acknowledged a zero-day</h2></header><ol style="margin-left:18px;color:var(--dim)"><li>Watch the CISA exploited list and the news feed here. A bug can be used for days before Microsoft names it.</li><li>Reduce exposure: block or disable the affected service, restrict who can reach it, and remove it from the internet.</li><li>Turn on extra logging for the affected product and hunt using the technique hunts in KRYPTIK.</li><li>Record the risk and who accepted it, and recheck when Microsoft publishes guidance.</li></ol></div>';
    }).catch(function () { ctx.view.innerHTML = '<div class="ph"><h1>Patch Tuesday</h1><p>The Microsoft release has not loaded yet. It is built every three hours, so try again shortly.</p></div>'; });
  }
  window.Patch = { render: render };
})();
