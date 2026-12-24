/* KRYPTIK Quick Check popup. All page text is built with textContent, never innerHTML. */
(function () {
  "use strict";
  var api = typeof browser !== "undefined" ? browser : chrome;
  var CFG = window.KRYPTIK_CONFIG, CHK = window.KryptikCheck;
  var $ = function (id) { return document.getElementById(id); };
  var busy = false, lastText = "";
  var LOOKUP_KEY = "kq_lookup", LOOKUP_TTL = 6 * 3600 * 1000;
  // KRYPTIK threat feeds (OpenPhish, Feodo and others). Cached for 6 hours so most checks need no download.
  function getLookup() {
    return api.storage.local.get(LOOKUP_KEY).then(function (o) {
      var c = o && o[LOOKUP_KEY]; if (c && Date.now() - c.t < LOOKUP_TTL) return c.d;
      return fetch(CFG.lookupDataUrl, { credentials: "omit" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (d) {
        var w = {}; w[LOOKUP_KEY] = { t: Date.now(), d: d }; return api.storage.local.set(w).catch(function () {}).then(function () { return d; });
      }).catch(function () { return c ? c.d : null; });
    });
  }

  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function card(title, cls) { var c = el("div", "card" + (cls ? " " + cls : "")); if (title) c.appendChild(el("h3", null, title)); return c; }
  function link(text, href) { var a = el("a", null, text); a.href = href; a.target = "_blank"; a.rel = "noopener noreferrer"; return a; }

  function scannerLinks(r) {
    var h = encodeURIComponent(r.host), box = el("div", "links");
    if (r.type === "ip") {
      box.appendChild(link("urlscan.io", "https://urlscan.io/ip/" + h));
      box.appendChild(link("VirusTotal", "https://www.virustotal.com/gui/ip-address/" + h));
      box.appendChild(link("AbuseIPDB", "https://www.abuseipdb.com/check/" + h));
    } else {
      box.appendChild(link("urlscan.io", "https://urlscan.io/domain/" + h));
      box.appendChild(link("VirusTotal", "https://www.virustotal.com/gui/" + (r.type === "url" ? "search/" + encodeURIComponent(r.input) : "domain/" + h)));
      box.appendChild(link("AbuseIPDB", "https://www.abuseipdb.com/check/" + h));
    }
    return box;
  }

  function render(r) {
    var out = $("out"); out.textContent = "";
    if (r.error) { out.appendChild(el("p", "warn", r.error)); return; }

    var v = card(null, "verdict " + r.verdict);
    var head = el("div", "risk"), left = el("div"), pct = el("span", "pct", String(r.risk)); pct.appendChild(el("small", null, "%"));
    left.appendChild(pct); left.appendChild(el("span", "lvl", r.verdictLabel)); head.appendChild(left);
    var rep = el("div", "reports"), nsig = r.signals.length;
    rep.appendChild(el("b", null, nsig + (nsig === 1 ? " warning" : " warnings")));
    rep.appendChild(el("span", null, r.blocklists.listed.length + " of " + r.blocklists.checked + " blocklists, " + r.feeds.length + " feed match" + (r.feeds.length === 1 ? "" : "es")));
    head.appendChild(rep); v.appendChild(head);
    var bar = el("div", "bar"), fill = el("i"); fill.style.width = Math.max(2, r.risk) + "%"; bar.appendChild(fill); v.appendChild(bar);
    v.appendChild(el("div", "target", r.input));
    var subs = { clean: r.signals.length ? "Small things worth knowing, nothing alarming." : "No warning signs found. That is not a guarantee it is safe.", suspicious: "Several warning signs. Be careful and look closer.", malicious: "Strong warning signs from several sources. Do not trust it." };
    v.appendChild(el("div", "sub", subs[r.verdict]));
    if (r.signals.length) {
      var ul = el("ul"); v.appendChild(ul); ul.style.marginTop = "8px";
      r.signals.forEach(function (s) { var li = el("li"); li.appendChild(el("span", "sev " + s.sev, s.sev)); li.appendChild(document.createTextNode(s.text)); ul.appendChild(li); });
    }
    if (r.confidenceNote) v.appendChild(el("p", "warn", r.confidenceNote));
    out.appendChild(v);

    if (r.type !== "ip" || r.ports.length) {
      var pc = card("Open ports" + (r.ips.length && r.type !== "ip" ? " on " + r.ips[0] : ""));
      if (r.ports.length) {
        var box = el("div", "ports"), sorted = r.ports.slice().sort(function (a, b) { return (b.risky ? 1 : 0) - (a.risky ? 1 : 0) || a.port - b.port; });
        sorted.slice(0, 12).forEach(function (p) { box.appendChild(el("span", "pill" + (p.risky ? " risky" : ""), String(p.port))); });
        pc.appendChild(box);
        if (sorted.length > 12) pc.appendChild(el("p", "muted", "+" + (sorted.length - 12) + " more open ports"));
      } else pc.appendChild(el("p", "muted", "None recorded by Shodan InternetDB."));
      out.appendChild(pc);
    }

    var summary = [], facts = card("Details"), dl = el("dl", "kv"); facts.appendChild(dl);
    function row(k, val) { if (!val) return; summary.push(k + ": " + val); dl.appendChild(el("dt", null, k)); dl.appendChild(el("dd", null, val)); }
    if (r.type !== "ip") {
      var w = r.whois;
      row("Domain age", r.age ? r.age.created + " (" + r.age.days + " days)" : "unknown");
      if (w) { row("Registrar", w.registrar); row("Expires", w.expires); row("Last changed", w.changed); row("Nameservers", (w.ns || []).join(", ")); row("Status", (w.status || []).join(", ")); }
      row("Resolves to", r.ips.join(", "));
    }
    var nw = r.network || {};
    row("ISP", nw.isp); row("Usage type", nw.usage); row("ASN", nw.asn ? "AS" + nw.asn : ""); row("Hostname", r.hostname); row("Domain name", nw.domain);
    row("Country", nw.country); row("City", nw.city); row("Range", r.ranges && r.ranges.length ? r.ranges.join(", ") : "");
    if (r.feedsChecked) row("Threat feeds", r.feeds.length ? "Listed: " + r.feeds.join(", ") : "No match in OpenPhish, Feodo, IPsum, Spamhaus DROP");
    if (r.blocklists.checked) {
      var n = r.blocklists.listed.length;
      row("Blocklists", n ? "Listed on " + r.blocklists.listed.join(", ") : "Not listed on " + (r.blocklists.checked - r.blocklists.failed - r.blocklists.refused) + " of " + r.blocklists.checked + " checked");
    }
    if (r.vulns.length && r.targetIp) {
      summary.push("Known CVEs: " + r.vulns.length + " listed by Shodan"); dl.appendChild(el("dt", null, "Known CVEs")); var dd = el("dd", null, r.vulns.length + " listed by Shodan. "); dd.appendChild(link("See them on Shodan", "https://www.shodan.io/host/" + encodeURIComponent(r.targetIp))); dl.appendChild(dd);
    }
    out.appendChild(facts);
    if (!dl.childNodes.length) facts.remove();

    if (r.notes.length) { var nc = card("Notes"); r.notes.forEach(function (t) { nc.appendChild(el("p", "muted", t)); }); out.appendChild(nc); }

    var more = card("Go deeper");
    var full = el("div", "links"); full.appendChild(link("Full KRYPTIK lookup", CFG.lookupBase + encodeURIComponent(r.host)));
    full.appendChild(link("WHOIS", "https://www.whois.com/whois/" + encodeURIComponent(r.host)));
    more.appendChild(full);
    more.appendChild(el("p", "muted", "This tool does not open the page or run a sandbox. For a remote scan or detonation, use an outside service (opens only when you click):"));
    more.appendChild(scannerLinks(r));
    out.appendChild(more);
    lastText = "KRYPTIK Quick Check: " + r.input + "\nRisk: " + r.risk + "% " + r.verdictLabel + " (" + r.signals.length + (r.signals.length === 1 ? " warning)" : " warnings)") +
      (r.signals.length ? "\n" + r.signals.map(function (s) { return "- [" + s.sev + "] " + s.text; }).join("\n") : "") +
      "\nOpen ports: " + (r.ports.map(function (p) { return p.port; }).join(", ") || "none recorded") + (summary.length ? "\n" + summary.join("\n") : "");
    var cp = el("button", "copy", "Copy summary"); cp.type = "button";
    cp.onclick = function () { navigator.clipboard.writeText(lastText).then(function () { cp.textContent = "Copied"; }, function () { cp.textContent = "Copy failed"; }); };
    out.appendChild(cp);
  }

  function run(value) {
    if (busy) return;
    var parsed = CHK.parseInput(value);
    if (parsed.error) { render({ error: parsed.error }); return; }  
    busy = true; $("go").disabled = true;
    Promise.resolve().then(function () {
      var out = $("out"); out.textContent = ""; out.appendChild(el("p", "spin", "Checking public sources…"));
      return CHK.check(parsed, { fetch: window.fetch.bind(window), getLookup: getLookup }).then(render);
    }).catch(function () { $("out").textContent = ""; $("out").appendChild(el("p", "warn", "Something went wrong. Try again.")); })
      .then(function () { busy = false; $("go").disabled = false; });
  }

  $("paste").addEventListener("click", function () {
    navigator.clipboard.readText().then(function (t) { t = (t || "").trim(); if (!t) return; $("q").value = t.split(/\s+/)[0]; run($("q").value); },
      function () { $("q").focus(); $("out").textContent = ""; $("out").appendChild(el("p", "warn", "The browser blocked clipboard access. Press Ctrl+V or Cmd+V in the box instead.")); });
  });
  $("f").addEventListener("submit", function (e) { e.preventDefault(); run($("q").value); });
  if (location.search.indexOf("tab") > -1 || window.innerWidth > 500) document.body.classList.add("tab");

  // A value sent from the right click menu is checked right away, then cleared.
  api.storage.local.get("kq_pending").then(function (o) {
    var v = o && o.kq_pending;
    if (v) { $("q").value = v; return api.storage.local.remove("kq_pending").then(function () { run(v); }); }
  });
})();
