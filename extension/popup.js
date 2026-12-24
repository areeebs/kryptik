/* KRYPTIK Quick Check popup. All page text is built with textContent, never innerHTML. */
(function () {
  "use strict";
  var api = typeof browser !== "undefined" ? browser : chrome;
  var CFG = window.KRYPTIK_CONFIG, CHK = window.KryptikCheck, EXT = window.KryptikExtras;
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
    if (r.type === "cve") return renderCve(r, out);
    if (r.type === "hash") return renderHash(r, out);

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
      if (r.mail) { row("Mail servers", r.mail.mx.length ? r.mail.mx.slice(0, 3).join(", ") : "none"); row("SPF", r.mail.spf); row("DMARC", r.mail.dmarc); }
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
    var cd = el("button", "copy", "Copy defanged"); cd.type = "button"; cd.style.marginLeft = "8px";
    cd.onclick = function () { navigator.clipboard.writeText(EXT.defang(r.input)).then(function () { cd.textContent = "Copied"; }, function () { cd.textContent = "Copy failed"; }); };
    out.appendChild(cp); out.appendChild(cd);
  }

  function renderCve(r, out) {
    var sev = r.cvss ? r.cvss.severity : "", cls = r.kev || sev === "critical" || sev === "high" ? "malicious" : sev === "medium" ? "suspicious" : "clean";
    var v = card(null, "verdict " + cls), head = el("div", "risk"), left = el("div");
    if (r.cvss) { left.appendChild(el("span", "cvss", String(r.cvss.score))); left.appendChild(el("span", "lvl", sev.toUpperCase())); } else left.appendChild(el("span", "lvl", r.found ? "No CVSS score yet" : "No record found"));
    head.appendChild(left);
    var rep = el("div", "reports"); rep.appendChild(el("b", null, r.kev ? "Exploited in the wild" : "Not on CISA exploited list"));
    rep.appendChild(el("span", null, r.epss ? "Exploit chance " + (r.epss.prob * 100).toFixed(2) + "% (EPSS)" : "No EPSS score")); head.appendChild(rep); v.appendChild(head);
    v.appendChild(el("div", "target", r.id));
    if (r.desc) v.appendChild(el("p", "sub", r.desc.length > 420 ? r.desc.slice(0, 420) + "…" : r.desc));
    if (!r.found) v.appendChild(el("p", "muted", "The ID may be reserved, brand new, or a typo."));
    if (r.confidenceNote) v.appendChild(el("p", "warn", r.confidenceNote));
    out.appendChild(v);
    var facts = card("Details"), dl = el("dl", "kv"); facts.appendChild(dl); var text = [r.id + (r.cvss ? " CVSS " + r.cvss.score + " " + sev : "")];
    function row(k, val) { if (!val) return; text.push(k + ": " + val); dl.appendChild(el("dt", null, k)); dl.appendChild(el("dd", null, val)); }
    row("Published", r.published); row("Last modified", r.modified); row("Weakness", r.cwe); row("Vector", r.cvss && r.cvss.vector);
    if (r.epss) row("Exploit probability", (r.epss.prob * 100).toFixed(2) + "% in 30 days, higher than " + (r.epss.pct * 100).toFixed(0) + "% of CVEs");
    if (r.kev) { row("CISA exploited list", "Yes, added " + r.kev.added + (r.kev.due ? ", fix due " + r.kev.due : "") + (r.kev.ransom ? ", used in ransomware" : "")); row("Product", [r.kev.vendor, r.kev.product].filter(Boolean).join(" ")); }
    if (dl.childNodes.length) out.appendChild(facts);
    var more = card("Go deeper"), box = el("div", "links");
    box.appendChild(link("Full KRYPTIK lookup", CFG.lookupBase + encodeURIComponent(r.id)));
    box.appendChild(link("NVD", "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(r.id)));
    box.appendChild(link("CISA KEV list", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"));
    more.appendChild(box); out.appendChild(more);
    lastText = text.join("\n") + (r.desc ? "\n" + r.desc : "");
    var cp = el("button", "copy", "Copy summary"); cp.type = "button";
    cp.onclick = function () { navigator.clipboard.writeText(lastText).then(function () { cp.textContent = "Copied"; }, function () { cp.textContent = "Copy failed"; }); };
    out.appendChild(cp);
  }

  function renderHash(r, out) {
    var v = card(null, "verdict clean"); v.style.borderLeftColor = "var(--b)";
    v.appendChild(el("div", "lvl", r.algo + " file hash")); v.appendChild(el("div", "target", r.input));
    v.appendChild(el("p", "sub", "A hash only identifies a file. There is no free lookup that works from a browser without a key, so no verdict is given here. Open it in a malware database (the hash is sent there only when you click):"));
    var box = el("div", "links"); r.links.forEach(function (l) { box.appendChild(link(l[0], l[1])); }); v.appendChild(box);
    out.appendChild(v);
  }

  function checkOpts() { return { fetch: window.fetch.bind(window), getLookup: getLookup, kevUrl: CFG.kevUrl, netintelUrl: CFG.netintelUrl }; }
  function run(value) {
    if (busy) return;
    var parsed = CHK.parseInput(value);
    if (parsed.error) { render({ error: parsed.error }); return; }  
    busy = true; $("go").disabled = true;
    Promise.resolve().then(function () {
      var out = $("out"); out.textContent = ""; out.appendChild(el("p", "spin", "Checking public sources…"));
      return EXT.checkAny(parsed, checkOpts()).then(render);
    }).catch(function () { $("out").textContent = ""; $("out").appendChild(el("p", "warn", "Something went wrong. Try again.")); })
      .then(function () { busy = false; $("go").disabled = false; });
  }

  $("paste").addEventListener("click", function () {
    navigator.clipboard.readText().then(function (t) { t = (t || "").trim(); if (!t) return; $("q").value = t.split(/\s+/)[0]; run($("q").value); },
      function () { $("q").focus(); $("out").textContent = ""; $("out").appendChild(el("p", "warn", "The browser blocked clipboard access. Press Ctrl+V or Cmd+V in the box instead.")); });
  });
  $("f").addEventListener("submit", function (e) { e.preventDefault(); run($("q").value); });
  if (location.search.indexOf("tab") > -1 || window.innerWidth > 500) document.body.classList.add("tab");

  /* ---------- tabs ---------- */
  function showTab(name) {
    ["check", "bulk", "decode"].forEach(function (t) { $("p-" + t).hidden = t !== name; });
    Array.prototype.forEach.call(document.querySelectorAll(".tabs button"), function (b) { var on = b.dataset.tab === name; b.classList.toggle("on", on); b.setAttribute("aria-selected", on ? "true" : "false"); });
  }
  Array.prototype.forEach.call(document.querySelectorAll(".tabs button"), function (b) { b.addEventListener("click", function () { showTab(b.dataset.tab); }); });
  function copyBtn(label, getText) { var b = el("button", "copy", label); b.type = "button"; b.onclick = function () { navigator.clipboard.writeText(getText()).then(function () { b.textContent = "Copied"; }, function () { b.textContent = "Copy failed"; }); }; return b; }

  /* ---------- bulk ---------- */
  var bulkRows = [];
  function chipFor(r) {
    if (r.error) return ["na", "error"];
    if (r.type === "hash") return ["na", "hash"];
    if (r.type === "cve") return [r.kev || (r.cvss && /critical|high/.test(r.cvss.severity)) ? "malicious" : r.cvss && r.cvss.severity === "medium" ? "suspicious" : r.found ? "clean" : "na", r.cvss ? r.cvss.score + " " + r.cvss.severity : r.found ? "no score" : "not found"];
    return [r.verdict, r.risk + "% " + r.riskLevel.toLowerCase()];
  }
  function reasonFor(r) {
    if (r.error || r.type === "hash") return "";
    if (r.type === "cve") return (r.kev ? "Exploited in the wild. " : "") + (r.epss ? "EPSS " + (r.epss.prob * 100).toFixed(1) + "%" : "");
    var rank = { critical: 4, high: 3, medium: 2, low: 1 }, top = r.signals.slice().sort(function (a, b) { return rank[b.sev] - rank[a.sev]; })[0];
    return top ? top.text : "No warning signs";
  }
  $("bulk-go").addEventListener("click", function () {
    var ex = EXT.extractIocs($("bulk-in").value, 30), out = $("bulk-out"); out.textContent = "";
    var note = ex.total + " indicator" + (ex.total === 1 ? "" : "s") + " found" + (ex.total > 30 ? ", checking the first 30" : "") + (ex.skippedPrivate ? ", " + ex.skippedPrivate + " private address" + (ex.skippedPrivate === 1 ? "" : "es") + " skipped" : "");
    $("bulk-note").textContent = $("bulk-in").value.trim() ? note : "Paste some text first."; if (!ex.items.length) { if ($("bulk-in").value.trim()) out.appendChild(el("p", "muted", "No IPs, domains, URLs, emails, CVEs or hashes found in that text.")); return; }
    $("bulk-go").disabled = true; bulkRows = [];
    var table = el("table", "bt"); out.appendChild(table);
    var rows = ex.items.map(function (it) { var tr = el("tr"), tt = el("td", "t", it.type), tv = el("td", "v", it.value.length > 46 ? it.value.slice(0, 44) + "…" : it.value), tc = el("td"); tc.appendChild(el("span", "spin", "…")); tr.appendChild(tt); tr.appendChild(tv); tr.appendChild(tc); table.appendChild(tr); return { it: it, tr: tr, tc: tc }; });
    var next = 0, done = 0;
    function worker() {
      if (next >= rows.length) return Promise.resolve();
      var row = rows[next++];
      return EXT.checkAny(row.it.value, checkOpts()).catch(function () { return { error: "failed" }; }).then(function (r) {
        var ch = chipFor(r), tc = row.tc; tc.textContent = ""; tc.appendChild(el("span", "chip " + ch[0], ch[1]));
        var why = reasonFor(r); if (why) tc.appendChild(el("div", "muted", why));
        row.tr.className = "go"; row.tr.title = "Open this in the Check tab"; row.tr.onclick = function () { $("q").value = row.it.value; showTab("check"); run(row.it.value); };
        bulkRows.push([row.it.value, row.it.type, ch[1], why].join("\t")); done++;
        $("bulk-note").textContent = note + ". Checked " + done + " of " + rows.length;
        return worker();
      });
    }
    Promise.all([worker(), worker(), worker()]).then(function () {
      $("bulk-go").disabled = false; $("bulk-note").textContent = note + ". Done.";
      out.appendChild(copyBtn("Copy table", function () { return "value\ttype\tresult\treason\n" + bulkRows.join("\n"); }));
    });
  });

  /* ---------- decode ---------- */
  var decText = "";
  function showDecoded(res) {
    var out = $("dec-out"); out.textContent = "";
    res.layers.forEach(function (l, i) {
      out.appendChild(el("div", "layer", (i + 1) + ". " + l.name));
      if (l.text !== undefined) { out.appendChild(el("pre", "dec", l.text)); }
      else out.appendChild(el("p", "muted", l.binary.length + " bytes of binary data"));
    });
    if (res.note) out.appendChild(el("p", "warn", res.note));
    if (res.final != null) {
      decText = res.final;
      var row = el("div", "row wrap"); row.appendChild(copyBtn("Copy result", function () { return decText; }));
      var f = el("button", "copy", "Find indicators in result"); f.type = "button"; f.onclick = function () { $("bulk-in").value = decText; showTab("bulk"); $("bulk-go").click(); };
      row.appendChild(f); out.appendChild(row);
    }
  }
  function needText() { var t = $("dec-in").value; if (t.trim()) return t; var out = $("dec-out"); out.textContent = ""; out.appendChild(el("p", "warn", "Paste some text in the box first.")); return ""; }
  function simple(text, label) { var out = $("dec-out"); out.textContent = ""; out.appendChild(el("div", "layer", label)); out.appendChild(el("pre", "dec", text)); decText = text; var row = el("div", "row"); row.appendChild(copyBtn("Copy result", function () { return decText; })); out.appendChild(row); }
  $("dec-go").addEventListener("click", function () { var v = needText(); if (v) EXT.decodeLayers(v).then(showDecoded); });
  $("dec-rot").addEventListener("click", function () { var v = needText(); if (v) simple(EXT.rot13(v), "ROT13"); });
  $("dec-rev").addEventListener("click", function () { var v = needText(); if (v) simple(v.split("").reverse().join(""), "Reversed"); });
  $("dec-defang").addEventListener("click", function () { var v = needText(); if (v) simple(EXT.defang(v), "Defanged"); });
  $("dec-refang").addEventListener("click", function () { var v = needText(); if (v) simple(EXT.refang(v), "Refanged"); });

  // A value sent from the right click menu is checked right away, then cleared.
  api.storage.local.get("kq_pending").then(function (o) {
    var v = o && o.kq_pending;
    if (v) { $("q").value = v; return api.storage.local.remove("kq_pending").then(function () { run(v); }); }
  });
})();
