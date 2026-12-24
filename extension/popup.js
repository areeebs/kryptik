/* KRYPTIK Quick Check popup. All page text is built with textContent, never innerHTML. */
(function () {
  "use strict";
  var api = typeof browser !== "undefined" ? browser : chrome;
  var Q = window.KryptikQueries, CTX = window.KryptikContext, HDR = window.KryptikHeaders, PL = window.KPayload;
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

  function getData(name, url) {
    var key = "kq_d_" + name;
    return api.storage.local.get(key).then(function (o) {
      var c = o && o[key]; if (c && Date.now() - c.t < LOOKUP_TTL) return c.d;
      return fetch(url, { credentials: "omit" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (d) {
        var w = {}; w[key] = { t: Date.now(), d: d }; return api.storage.local.set(w).catch(function () {}).then(function () { return d; });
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
      box.appendChild(link("VirusTotal", "https://www.virustotal.com/gui/" + (r.type === "url" ? "search/" + encodeURIComponent(r.url || r.input) : "domain/" + h)));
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
    if (r.anon && r.anon.length) {
      var an = el("div", "anon"); an.appendChild(el("b", null, (r.type === "ip" ? "" : "Server it points to: ") + r.anon.map(function (a) { return a.kind; }).join(", ")));
      an.appendChild(el("span", null, r.anon.map(function (a) { return a.kind + ": " + (a.sure ? "confirmed by " : "") + a.basis; }).join("; "))); v.appendChild(an);
    }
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
        function pills(list) { list.forEach(function (p) { box.appendChild(el("span", "pill" + (p.risky ? " risky" : ""), String(p.port))); }); }
        pills(sorted.slice(0, 12)); pc.appendChild(box);
        if (sorted.length > 12) { var more = el("button", "copy", "Show all " + sorted.length + " ports"); more.type = "button"; more.style.marginTop = "6px"; more.onclick = function () { pills(sorted.slice(12)); more.remove(); }; pc.appendChild(more); }
        var many = sorted.length > 30, vpn = (r.tags || []).some(function (t) { return /vpn|proxy|tor/i.test(t); });
        pc.appendChild(el("p", "muted", "Shodan scan data." + (many ? " This many open ports is unusual. It is common on " + (vpn ? "VPN and proxy servers" : "VPN, proxy and honeypot servers") + " and on devices that answer on every port." : "")));
      } else pc.appendChild(el("p", "muted", "None recorded by Shodan. That does not mean nothing is open."));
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
    if (r.anon && r.anon.length) row("VPN or proxy", r.anon.map(function (a) { return a.kind + " (" + (a.sure ? "confirmed, " : "likely, ") + a.basis + ")"; }).join("; "));
    row("Country", nw.country); row("City", nw.city); row("Shodan tags", (r.tags || []).join(", ")); row("Range", r.ranges && r.ranges.length ? r.ranges.join(", ") : "");
    if (r.feedsChecked) row("Threat feeds", r.feeds.length ? "Listed: " + r.feeds.join(", ") : "No match in OpenPhish, Feodo, IPsum, Spamhaus DROP");
    if (r.blocklists.checked) {
      var n = r.blocklists.listed.length;
      row("Blocklists", n ? "Listed on " + r.blocklists.listed.join(", ") : "Not on any of the " + (r.blocklists.checked - r.blocklists.failed - r.blocklists.refused) + " email spam blocklists that answered" + (r.blocklists.failed + r.blocklists.refused ? " (" + r.blocklists.checked + " asked)" : ""));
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
      "\nOpen ports (Shodan): " + (r.ports.map(function (p) { return p.port; }).join(", ") || "none recorded") + (summary.length ? "\n" + summary.join("\n") : "");
    var cp = el("button", "copy", "Copy summary"); cp.type = "button";
    cp.onclick = function () { navigator.clipboard.writeText(lastText).then(function () { cp.textContent = "Copied"; }, function () { cp.textContent = "Copy failed"; }); };
    var cd = el("button", "copy", "Copy defanged"); cd.type = "button"; cd.style.marginLeft = "8px";
    cd.onclick = function () { navigator.clipboard.writeText(EXT.defang(r.input)).then(function () { cd.textContent = "Copied"; }, function () { cd.textContent = "Copy failed"; }); };
    out.appendChild(cp); out.appendChild(cd);
    if (r.type === "email" && r.email) {
      var xc = card("Email breaches"), xb = el("button", "copy", "Check breaches (sends this address to XposedOrNot)"); xb.type = "button"; xb.style.marginTop = "0";
      var xr = el("div"); xc.appendChild(xb); xc.appendChild(xr); xc.appendChild(el("p", "muted", "Free, no key. Names of breaches only. The address is sent to XposedOrNot only when you press the button.")); out.appendChild(xc);
      xb.onclick = function () {
        xb.disabled = true; xr.textContent = "";
        fetch("https://api.xposedornot.com/v1/check-email/" + encodeURIComponent(r.email), { credentials: "omit" }).then(function (res) { if (res.status === 429) throw "limit"; return res.json(); }).then(function (jn) {
          xb.disabled = false; var l = jn && jn.breaches && jn.breaches[0];
          xr.appendChild(el("p", l && l.length ? "warn" : "muted", l && l.length ? "Found in " + l.length + " known breaches: " + l.slice(0, 25).join(", ") + (l.length > 25 ? " and " + (l.length - 25) + " more" : "") + "." : "No breach on record at XposedOrNot. That does not prove it was never exposed."));
        }).catch(function (e) { xb.disabled = false; xr.appendChild(el("p", "warn", e === "limit" ? "XposedOrNot's free limit was reached (about 25 an hour, 100 a day). Try later." : "XposedOrNot did not answer. Try again.")); });
      };
    }
    addExtras(r, out);
  }

  /* "In KRYPTIK intel" and "Find it in your logs" cards, added under a result. */
  function addExtras(r, out) {
    var ctxCard = card("In KRYPTIK intel"); ctxCard.hidden = true; out.appendChild(ctxCard);
    if (r.type !== "hash") {
      var wants = r.type === "cve" ? ["actors", "news"] : ["news", "iocs"];
      Promise.all(wants.map(function (n) { return getData(n, CFG[n + "Url"]); })).then(function (res) {
        var D = {}; wants.forEach(function (n, i) { D[n] = n === "news" ? (res[i] && res[i].items) : res[i]; });
        var c = CTX.build(r, D), any = false;
        function line(k, node) { var p = el("div", "ctxrow"); p.appendChild(el("b", null, k + " ")); p.appendChild(node); ctxCard.appendChild(p); any = true; }
        if (c.actors.length) { var s = el("span"); c.actors.slice(0, 4).forEach(function (a, i) { if (i) s.appendChild(document.createTextNode(", ")); s.appendChild(link(a.name + (a.origin ? " (" + a.origin + ")" : ""), CFG.siteBase + "#/actors/" + encodeURIComponent(a.id))); }); line("Used by", s); }
        if (c.techniques.length) line("ATT&CK techniques", el("span", null, c.techniques.join(", ")));
        c.iocs.forEach(function (i) { line("KRYPTIK indicator", el("span", null, i.v + ", score " + i.score + " " + i.band + ", from " + i.src.join(", ") + (i.last ? ", last seen " + i.last : ""))); });
        c.news.forEach(function (n) { var s = el("span"); s.appendChild(link(n.t, n.u)); s.appendChild(document.createTextNode(" (" + n.d + ")")); line("In the news", s); });
        if (any) ctxCard.hidden = false; else ctxCard.remove();
      }).catch(function () { ctxCard.remove(); });
    } else ctxCard.remove();
    if (r.type === "domain" || r.type === "url" || r.type === "email") {
      var cc = card("Certificates (public logs)"); cc.appendChild(el("p", "spin", "Looking in Certificate Transparency logs…")); out.appendChild(cc);
      CHK.certInfo(CHK.makeGet(window.fetch.bind(window), 12000), r.host, Date.now()).then(function (c) {
        cc.textContent = ""; cc.appendChild(el("h3", null, "Certificates (public logs)"));
        if (!c) { cc.appendChild(el("p", "muted", "The certificate log service did not answer.")); return; }
        if (!c.count) { cc.appendChild(el("p", "muted", "No certificate issued for this exact name appears in the logs.")); return; }
        var dl2 = el("dl", "kv"); cc.appendChild(dl2);
        function row2(k, val) { dl2.appendChild(el("dt", null, k)); dl2.appendChild(el("dd", null, val)); }
        row2("Newest certificate", c.issuer + ", valid " + c.validFrom + " to " + c.validTo);
        row2("Status", c.daysLeft < 0 ? "Expired " + (-c.daysLeft) + " days ago" : "Expires in " + c.daysLeft + " days");
        row2("Earliest returned", c.firstSeen + " (" + c.count + " certificates returned, the service may show only recent ones)"); if (c.wildcard) row2("Wildcard", "Yes, covers subdomains");
        cc.appendChild(el("p", "muted", "These are certificates issued for this name. It is not the certificate the site shows right now; checking that would mean connecting to the site."));
      });
    }
    if (r.type === "cve") {
      getData("sigma", CFG.sigmaUrl).then(function (d) {
        var m = d && d.rules ? d.rules.filter(function (x) { return x.cv.indexOf(r.id) >= 0; }) : [];
        if (!m.length) return;
        var sc = card("Detection rules for " + r.id);
        m.slice(0, 5).forEach(function (x) { var p = el("div", "ctxrow"); p.appendChild(el("span", "sev " + (x.l === "critical" ? "critical" : x.l === "high" ? "high" : x.l === "medium" ? "medium" : "low"), x.l || "n/a")); p.appendChild(link(x.t, d.base + x.p)); p.appendChild(el("div", "muted", (x.ls ? x.ls + ", " : "") + "by " + x.a)); sc.appendChild(p); });
        if (m.length > 5) sc.appendChild(el("p", "muted", "+" + (m.length - 5) + " more. Search all on KRYPTIK."));
        var b = el("div", "links"); b.appendChild(link("All rules for this CVE", CFG.siteBase + "#/osint/rules/" + encodeURIComponent(r.id))); sc.appendChild(b);
        sc.appendChild(el("p", "muted", "Sigma rules from SigmaHQ (Detection Rule License 1.1). They open on GitHub with the author credited."));
        out.appendChild(sc);
      });
    }
    var kind = r.type === "hash" ? "hash" : (r.type === "ip" || (r.type === "url" && r.ip)) ? "ip" : r.type === "cve" ? "" : "domain", val = r.type === "hash" ? r.input : r.host;
    if (!kind) return;
    var qc = card("Find it in your logs"), row = el("div", "qrow"), sel = el("select"), pre = el("pre", "dec"), cp = el("button", "copy", "Copy query"); cp.type = "button"; cp.style.marginTop = "0";
    sel.setAttribute("aria-label", "Query language");
    var langs = Q.LANGS.filter(function (l) { return Q.query(l[0], kind, val); });
    langs.forEach(function (l) { var o = el("option", null, l[1]); o.value = l[0]; sel.appendChild(o); });
    function draw() { pre.textContent = Q.query(sel.value, kind, val); }
    api.storage.local.get("kq_lang").then(function (o) { if (o && o.kq_lang && langs.some(function (l) { return l[0] === o.kq_lang; })) sel.value = o.kq_lang; draw(); });
    sel.onchange = function () { api.storage.local.set({ kq_lang: sel.value }); draw(); };
    cp.onclick = function () { navigator.clipboard.writeText(pre.textContent).then(function () { cp.textContent = "Copied"; setTimeout(function () { cp.textContent = "Copy query"; }, 1500); }, function () { cp.textContent = "Copy failed"; }); };
    row.appendChild(sel); row.appendChild(cp); qc.appendChild(row); qc.appendChild(pre); qc.appendChild(el("p", "muted", "Field names follow each product's standard schema. Rename them if your logs differ.")); out.appendChild(qc);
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
    addExtras(r, out);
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
    addExtras(r, out);
  }

  function checkOpts() { return { fetch: window.fetch.bind(window), getLookup: getLookup, getNetintel: function () { return getData("netintel", CFG.netintelUrl); }, kevUrl: CFG.kevUrl, netintelUrl: CFG.netintelUrl }; }
  // A sentence or a copied block: pick out the indicator instead of failing.
  function pickFromText(value) {
    var ex = EXT.extractIocs(value, 12), out = $("out"); out.textContent = "";
    if (!ex.items.length) { out.appendChild(el("p", "warn", "No IP address, domain, URL, email, CVE ID or file hash found in that text.")); return; }
    if (ex.items.length === 1) { $("q").value = ex.items[0].value; run(ex.items[0].value, "Found a " + ex.items[0].type + " in your text"); return; }
    var c = card("Found " + ex.items.length + " indicators in your text"), box = el("div", "links");
    ex.items.forEach(function (it) { var b = el("button", "sm", it.value.length > 34 ? it.value.slice(0, 32) + "…" : it.value); b.type = "button"; b.title = it.type + ": " + it.value; b.onclick = function () { $("q").value = it.value; run(it.value); }; box.appendChild(b); });
    c.appendChild(box);
    var all = el("button", "copy", "Check all in Bulk"); all.type = "button"; all.onclick = function () { $("bulk-in").value = value; showTab("bulk"); $("bulk-go").click(); };
    c.appendChild(el("p", "muted", "Pick one to check.")); c.appendChild(all); out.appendChild(c);
  }
  function run(value, foundNote) {
    if (busy) return;
    if (/\s/.test(String(value).trim())) return pickFromText(String(value));
    var parsed = CHK.parseInput(value);
    if (parsed.error) { render({ error: parsed.error }); return; }  
    busy = true; $("go").disabled = true;
    Promise.resolve().then(function () {
      var out = $("out"); out.textContent = ""; out.appendChild(el("p", "spin", "Checking public sources…"));
      return EXT.checkAny(parsed, checkOpts()).then(function (r) { render(r); if (foundNote && !r.error) { var n = el("p", "muted", foundNote + ": " + value); $("out").insertBefore(n, $("out").firstChild); } });
    }).catch(function () { $("out").textContent = ""; $("out").appendChild(el("p", "warn", "Something went wrong. Try again.")); })
      .then(function () { busy = false; $("go").disabled = false; });
  }

  $("paste").addEventListener("click", function () {
    navigator.clipboard.readText().then(function (t) { t = (t || "").trim(); if (!t) return; $("q").value = t.length > 200 ? t.slice(0, 200) + "…" : t; run(t); },
      function () { $("q").focus(); $("out").textContent = ""; $("out").appendChild(el("p", "warn", "The browser blocked clipboard access. Press Ctrl+V or Cmd+V in the box instead.")); });
  });
  $("f").addEventListener("submit", function (e) { e.preventDefault(); run($("q").value); });
  if (location.search.indexOf("tab") > -1 || window.innerWidth > 500) document.body.classList.add("tab");

  /* ---------- tabs ---------- */
  function showTab(name) {
    ["check", "bulk", "decode", "headers", "payload"].forEach(function (t) { $("p-" + t).hidden = t !== name; });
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

  /* ---------- email headers ---------- */
  $("hdr-go").addEventListener("click", function () {
    var out = $("hdr-out"); out.textContent = ""; var txt = $("hdr-in").value;
    if (!txt.trim()) { out.appendChild(el("p", "warn", "Paste the email headers in the box first.")); return; }
    var r = HDR.parse(txt); $("hdr-note").textContent = "";
    if (r.error) { out.appendChild(el("p", "warn", r.error)); return; }
    var top = card("Sender checks"), au = el("div", "auth");
    ["spf", "dkim", "dmarc"].forEach(function (k) { var v = r.auth[k], cls = v === "pass" ? "pass" : /fail|reject|error/.test(v) ? "bad" : "unk"; au.appendChild(el("span", cls, k.toUpperCase() + ": " + v)); });
    top.appendChild(au);
    [["From", r.from], ["Reply-To", r.replyTo], ["Return-Path", r.returnPath], ["Subject", r.subject], ["Date", r.date]].forEach(function (p) { if (p[1]) { var d = el("div", "ctxrow"); d.appendChild(el("b", null, p[0] + ": ")); d.appendChild(document.createTextNode(p[1])); top.appendChild(d); } });
    out.appendChild(top);
    var sg = card("Warnings");
    if (r.signals.length) { var ul = el("ul"); r.signals.forEach(function (s) { var li = el("li"); li.appendChild(el("span", "sev " + s.sev, s.sev)); li.appendChild(document.createTextNode(s.text)); ul.appendChild(li); }); sg.appendChild(ul); }
    else sg.appendChild(el("p", "muted", "No problems found in the headers. That is not proof the message is safe."));
    out.appendChild(sg);
    if (r.hops.length) {
      var hp = card("Route, oldest first"), tb = el("table", "tbl2");
      r.hops.forEach(function (x, i) { var tr = el("tr"); tr.appendChild(el("td", null, String(i + 1))); var td = el("td"); td.appendChild(document.createTextNode((x.from || "?") + " to " + (x.by || "?"))); if (x.ips.length) td.appendChild(el("div", "ip muted", x.ips.join(", "))); tr.appendChild(td); tr.appendChild(el("td", "muted", x.delay == null ? "" : "+" + (x.delay >= 60 ? Math.round(x.delay / 60) + " min" : x.delay + " s"))); tb.appendChild(tr); });
      hp.appendChild(tb); out.appendChild(hp);
    }
    if (r.ips.length) {
      var b = el("button", "copy", "Check " + r.ips.length + " sender IP" + (r.ips.length === 1 ? "" : "s")); b.type = "button";
      b.onclick = function () { $("bulk-in").value = r.ips.join("\n") + (r.fromDomain ? "\n" + r.fromDomain : ""); showTab("bulk"); $("bulk-go").click(); };
      out.appendChild(b);
    }
  });

  /* ---------- payload checker (logic shared with the site: lib/payload.js is a copy of docs/js/payload.js) ---------- */
  var plText = "";
  function mitre(t) { return "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"; }
  $("pl-go").addEventListener("click", function () {
    var out = $("pl-out"); out.textContent = ""; var txt = $("pl-in").value;
    if (!txt.trim()) { out.appendChild(el("p", "warn", "Paste something to check first.")); return; }
    var r = PL.analyze(txt), cls = /Very likely|Likely/.test(r.verdict) ? "malicious" : /Suspicious|Minor/.test(r.verdict) ? "suspicious" : "neutral";
    var v = card(null, "verdict " + cls); v.appendChild(el("div", "lvl", r.verdict));
    v.appendChild(el("p", "sub", r.note)); out.appendChild(v);
    var fc = card(r.findings.length ? r.findings.length + " sign" + (r.findings.length === 1 ? "" : "s") + " found" : "What was checked");
    if (!r.findings.length) fc.appendChild(el("p", "muted", "No known pattern matched (" + PL.RULES + " patterns checked)."));
    r.findings.forEach(function (f) {
      var d = el("div", "fnd"), line = el("div"); line.appendChild(el("span", "sev " + f.sev, f.sev)); line.appendChild(document.createTextNode(f.title + " ")); line.appendChild(link(f.tech, mitre(f.tech))); d.appendChild(line);
      d.appendChild(el("div", "muted", f.why + (f.layer ? " Found after decoding layer " + f.layer + "." : ""))); d.appendChild(el("div", "sn", f.snippet)); fc.appendChild(d);
    });
    out.appendChild(fc);
    if (r.layers.length > 1) {
      var lc = card("Decoded layers");
      r.layers.slice(1).forEach(function (l) { lc.appendChild(el("div", "layer", "Layer " + l.n)); lc.appendChild(el("pre", "dec", l.t.length > 700 ? l.t.slice(0, 700) + "…" : l.t)); });
      out.appendChild(lc);
    }
    var ind = r.indicators, items = [];
    ind.urls.forEach(function (u) { items.push(["URL", u]); }); ind.ips.forEach(function (i) { items.push(["IP", i]); }); ind.domains.forEach(function (d) { items.push(["Domain", d]); });
    if (items.length) {
      var ic = card("Indicators found");
      items.slice(0, 30).forEach(function (it) {
        var row = el("div", "ind"); row.appendChild(el("span", "muted", it[0])); row.appendChild(el("span", null, it[1].length > 60 ? it[1].slice(0, 58) + "…" : it[1]));
        var b = el("button", "sm", "Check"); b.type = "button"; b.onclick = function () { $("q").value = it[1]; showTab("check"); run(it[1]); }; row.appendChild(b); ic.appendChild(row);
      });
      out.appendChild(ic);
    }
    plText = "KRYPTIK payload check: " + r.verdict + "\n" + r.findings.map(function (f) { return "- [" + f.sev + "] " + f.title + " (" + f.tech + "): " + f.why; }).join("\n") + (items.length ? "\nIndicators: " + items.map(function (i) { return EXT.defang(i[1]); }).join(", ") : "") + "\n" + r.note;
    out.appendChild(copyBtn("Copy report", function () { return plText; }));
  });

  // A value sent from the right click menu is checked right away, then cleared.
  api.storage.local.get("kq_pending").then(function (o) {
    var v = o && o.kq_pending;
    if (v) { $("q").value = v; return api.storage.local.remove("kq_pending").then(function () { run(v); }); }
  });
})();
