/* KRYPTIK integrations: feeds other tools can pull on a schedule, plus how to plug them in. */
(function () {
  "use strict";
  var esc = window.Charts.esc, fmt = window.Charts.fmt;
  function base() { return location.href.split("#")[0].replace(/[^\/]*$/, ""); }
  var FILES = [
    ["kryptik.stix.json", "STIX 2.1 bundle", "Indicators, exploited vulnerabilities and threat actors. For OpenCTI, MISP, ThreatConnect, Anomali, Sentinel and anything that reads STIX.", "stix_objects", "objects"],
    ["indicators.csv", "Indicators, CSV", "Every scored indicator with severity, sources and dates. Opens in Excel and imports into most tools.", "stix_indicators", "indicators"],
    ["blocklist_ips_high.txt", "Firewall blocklist", "High and critical IPs and ranges, one per line. Point a Palo Alto external dynamic list, Fortinet threat feed or Cisco feed at it.", "blocklist", "entries"],
    ["sentinel_watchlist_ips.csv", "Sentinel watchlist, IPs", "Upload as a Microsoft Sentinel watchlist. SearchKey is the address.", "ips", "entries"],
    ["sentinel_watchlist_urls.csv", "Sentinel watchlist, URLs", "Phishing URLs for a Sentinel watchlist.", "urls", "entries"],
    ["secops_reference_ips.txt", "Google SecOps reference list, IPs", "Create a reference list in SecOps and paste or upload this file.", "ips", "entries"],
    ["secops_reference_urls.txt", "Google SecOps reference list, URLs", "Phishing URLs for a SecOps reference list.", "urls", "entries"]
  ];
  var GUIDES = [
    ["Microsoft Sentinel", "Threat Intelligence, Import, upload indicators.csv, or upload the STIX bundle through the Upload Indicators API (batches of 100 objects). For quick matching, create a watchlist from sentinel_watchlist_ips.csv and join it in analytic rules with _GetWatchlist('name')."],
    ["Microsoft Defender XDR", "Settings, Endpoints, Indicators, Import. Turn blocklist_ips_high.txt into the Defender CSV template (IndicatorType IpAddress, Action Block) and upload it."],
    ["Google SecOps", "Settings, Reference Lists, create a list of type IP or CIDR from secops_reference_ips.txt, then use it in YARA-L: $e.target.ip in %kryptik_ips."],
    ["OpenCTI, MISP, ThreatConnect, Anomali", "Import the STIX bundle URL below as a file or add it as a STIX feed. Objects keep stable IDs, so repeated pulls update instead of duplicating."],
    ["Firewalls and proxies", "Use the blocklist URL as an external dynamic list (Palo Alto), threat feed connector (Fortinet) or feed (Cisco, Check Point). They refetch on their own schedule."],
    ["SOAR, ticketing and incident response", "TheHive, Cortex XSOAR, Splunk SOAR, ServiceNow and Jira can all run a scheduled job that pulls the files below. The script on this page shows the pattern: fetch, filter by severity, create a ticket or push to your case tool."]
  ];
  function row(f, ex, base) {
    var url = base + "exports/" + f[0];
    return '<div class="rule"><b>' + esc(f[1]) + '</b><span class="muted">' + (ex[f[3]] != null ? fmt(ex[f[3]]) + " " + f[4] : "") + '</span><span class="muted" style="flex:1 1 100%;order:3;font-weight:400">' + esc(f[2]) + '</span><span class="mono" style="flex:1 1 100%;order:4;font-size:12px;word-break:break-all;color:var(--dim)">' + esc(url) + '</span><span style="order:5;display:flex;gap:8px"><button class="btn" data-copy="' + esc(url) + '" type="button">Copy URL</button><a class="btn" href="' + esc(url) + '" download>Download</a></span></div>';
  }

  function subscribeCard(b) {
    var cfg = window.KRYPTIK || {}, user = cfg.newsletter;
    var rss = [["news.xml", "Threat news"], ["exploited.xml", "Newly exploited vulnerabilities"], ["daily.xml", "Daily brief"]];
    var form = user ?
      '<form class="sub" action="https://buttondown.email/api/emails/embed-subscribe/' + encodeURIComponent(user) + '" method="post" target="_blank"><label class="sr" for="sub-e">Email address</label><input id="sub-e" type="email" name="email" placeholder="you@company.com" required><button class="btn pri" type="submit">Email me the daily brief</button></form><p class="muted">You get a confirmation email first. Every email has an unsubscribe link.</p>' :
      '<p class="muted">Email delivery is not switched on for this copy yet. Until it is, use the RSS feeds, or paste a feed into any RSS to email service.</p>';
    return '<div class="card"><header><h2>Daily email and RSS</h2><span class="muted">a brief every morning, or follow it in your reader</span></header>' + form +
      '<div class="tags" style="margin:14px 0">' + rss.map(function (r) { var u = b + "feeds/" + r[0]; return '<button class="btn" data-copy="' + esc(u) + '" type="button">Copy RSS: ' + esc(r[1]) + "</button>"; }).join("") + "</div>" +
      '<h3 style="margin:18px 0 8px">What the email looks like</h3><div class="tags" style="margin-bottom:10px"><button class="pill on" data-prev="digest.html" type="button">Light mode</button><button class="pill" data-prev="digest_dark.html" type="button">Dark mode</button></div><p class="muted" style="margin-bottom:10px">This is built from today\'s data. <a href="' + esc(b + "exports/digest.html") + '" target="_blank" rel="noopener noreferrer">Open it in its own tab</a>.</p><iframe id="mailprev" title="Daily email preview" src="' + esc(b + "exports/digest.html") + '" sandbox="" style="width:100%;height:640px;border:1px solid var(--line2);background:#060306"></iframe></div>';
  }
  function render(ctx) {
    var ex = (ctx.D.summary || {}).exports || {}, b = base();
    var script = "# Pull KRYPTIK every hour and open a ticket for each new critical indicator\nimport json, urllib.request\nbundle = json.load(urllib.request.urlopen(\"" + b + "exports/kryptik.stix.json\"))\nfor o in bundle[\"objects\"]:\n    if o[\"type\"] == \"indicator\" and \"critical\" in o.get(\"labels\", []):\n        print(o[\"name\"], o[\"description\"])   # replace with your ticketing or case API call";
    var curl = "curl -s " + b + "exports/blocklist_ips_high.txt -o kryptik_blocklist.txt";
    ctx.view.innerHTML = '<div class="ph"><h1>Integrations</h1><p>Plug KRYPTIK into the tools your team already uses. Every file below is rebuilt every three hours and has a fixed address, so other platforms can fetch it on a schedule.</p></div>' +
      subscribeCard(b) + '<div class="card mt"><header><h2>Feeds</h2><span class="muted">plain files, no key needed</span></header>' + FILES.map(function (f) { return row(f, ex, b); }).join("") + "</div>" +
      '<div class="card mt"><header><h2>How to connect</h2><span class="muted">steps are from each vendor\'s documented flow, not tested against your tenant</span></header>' +
      GUIDES.map(function (g) { return '<div class="rule"><b>' + esc(g[0]) + '</b><span class="muted" style="flex:1 1 100%;order:3;font-weight:400">' + esc(g[1]) + "</span></div>"; }).join("") + "</div>" +
      '<div class="grid g2 mt"><div class="card"><header><h2>Scheduled pull, shell</h2><button class="btn" data-copy="' + esc(curl) + '" type="button">Copy</button></header><pre class="code"><code>' + esc(curl) + '</code></pre></div>' +
      '<div class="card"><header><h2>Scheduled pull, Python</h2><button class="btn" data-copy="' + esc(script) + '" type="button">Copy</button></header><pre class="code"><code>' + esc(script) + "</code></pre></div></div>" +
      '<div class="card mt"><header><h2>About TAXII</h2></header><p>KRYPTIK is a static site, and a TAXII 2.1 server needs live endpoints with special response headers, so it cannot serve TAXII by itself. Tools that accept a STIX file or URL work as they are. If your platform only speaks TAXII, run a small open source server such as medallion or OpenTAXII next to it and load kryptik.stix.json into a collection. I can add a ready made setup for that.</p></div>';
    ctx.view.onclick = function (e) {
      var pv = e.target.closest("[data-prev]"); if (pv) { var f = document.getElementById("mailprev"); if (f) f.src = base() + "exports/" + pv.getAttribute("data-prev"); [].forEach.call(ctx.view.querySelectorAll("[data-prev]"), function (b) { b.classList.toggle("on", b === pv); }); return; }
      var t = e.target.closest("[data-copy]"); if (!t) return;
      var v = t.getAttribute("data-copy"), old = t.textContent;
      function done() { t.textContent = "Copied"; setTimeout(function () { t.textContent = old; }, 1400); }
      function fb() { var ta = document.createElement("textarea"); ta.value = v; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch (x) { } ta.remove(); done(); }
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(v).then(done, fb); else fb();
    };
  }
  window.Integrate = { render: render };
})();
