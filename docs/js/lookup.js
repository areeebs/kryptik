/* KRYPTIK lookup: type an IP, domain, URL, port, CVE, technique, actor or any words.
   Checks every list KRYPTIK ingests, then (only when you look up an IP or domain) asks three free public
   services from your browser: Shodan InternetDB for open ports, ipwho.is for network owner and place,
   and Cloudflare DNS for what a domain resolves to. Nothing is sent anywhere for plain text searches. */
(function () {
  "use strict";
  var C = window.Charts, esc = C.esc, fmt = C.fmt;
  var LK = null, LKP = null;

  var PORTS = {
    21: ["FTP", "File transfer in clear text. Often brute forced and used to stage tools.", ["T1078", "T1105"], ["ftp"]],
    22: ["SSH", "Remote shell. The most brute forced port on the internet.", ["T1021.004", "T1110"], ["ssh"]],
    23: ["Telnet", "Clear text remote shell. Should never face the internet. Mirai style botnets scan it.", ["T1021", "T1110"], ["telnet"]],
    25: ["SMTP", "Mail relay. Abused for spam, phishing and open relay.", ["T1566", "T1071.003"], ["exchange", "smtp"]],
    53: ["DNS", "Name service. Open resolvers are used for amplification and tunnelling.", ["T1071.004", "T1568"], ["dns", "bind"]],
    80: ["HTTP", "Web server. Check for exposed admin panels and old software.", ["T1190"], []],
    110: ["POP3", "Mail retrieval in clear text.", ["T1114"], []],
    111: ["rpcbind", "Remote procedure call mapper, often exposes NFS.", ["T1210"], ["rpc"]],
    135: ["MS RPC", "Windows remote procedure calls. Lateral movement path.", ["T1021.003", "T1047"], ["rpc"]],
    139: ["NetBIOS", "Legacy Windows file sharing.", ["T1135", "T1021.002"], ["netbios"]],
    143: ["IMAP", "Mail access.", ["T1114"], []],
    161: ["SNMP", "Network management. Default community strings leak device detail.", ["T1602", "T1046"], ["snmp"]],
    389: ["LDAP", "Directory service. Exposed LDAP leaks users and is used in Active Directory attacks.", ["T1087.002", "T1018"], ["ldap", "active directory"]],
    443: ["HTTPS", "Web server over TLS. Check the certificate and the software behind it.", ["T1190"], []],
    445: ["SMB", "Windows file sharing. EternalBlue, ransomware spread and relay attacks.", ["T1021.002", "T1210", "T1486"], ["smb"]],
    465: ["SMTPS", "Mail submission over TLS.", ["T1566"], []],
    587: ["Mail submission", "Authenticated mail sending, abused with stolen credentials.", ["T1078", "T1566"], []],
    993: ["IMAPS", "Mail access over TLS.", ["T1114"], []],
    1433: ["MS SQL", "SQL Server. Brute force and xp_cmdshell abuse.", ["T1190", "T1059"], ["sql server"]],
    1521: ["Oracle DB", "Oracle database listener.", ["T1190"], ["oracle"]],
    1883: ["MQTT", "IoT messaging, often unauthenticated.", ["T1190"], ["mqtt"]],
    2049: ["NFS", "Network file system, exports can be mounted by anyone if misconfigured.", ["T1135"], ["nfs"]],
    2375: ["Docker API", "Unauthenticated Docker API means remote code execution and cryptominers.", ["T1610", "T1496"], ["docker"]],
    3306: ["MySQL", "Database. Should not be public.", ["T1190", "T1110"], ["mysql"]],
    3389: ["RDP", "Windows remote desktop. Ransomware operators buy and brute force access here.", ["T1021.001", "T1133", "T1110"], ["rdp", "remote desktop"]],
    5060: ["SIP", "VoIP signalling. Toll fraud and scanning.", ["T1046"], ["sip"]],
    5432: ["PostgreSQL", "Database. Should not be public.", ["T1190", "T1110"], ["postgres"]],
    5601: ["Kibana", "Elastic dashboards. Often exposed without login.", ["T1190"], ["kibana"]],
    5900: ["VNC", "Remote desktop, frequently without a strong password.", ["T1021.005", "T1133"], ["vnc"]],
    5985: ["WinRM", "Windows remote management over HTTP.", ["T1021.006"], ["winrm"]],
    5986: ["WinRM TLS", "Windows remote management over HTTPS.", ["T1021.006"], ["winrm"]],
    6379: ["Redis", "In memory database. Open instances give code execution.", ["T1190", "T1059"], ["redis"]],
    8080: ["HTTP alternate", "Often a proxy, admin panel or development server.", ["T1190"], []],
    8443: ["HTTPS alternate", "Often a management interface.", ["T1190"], []],
    9200: ["Elasticsearch", "Search database. Open clusters leak data and get wiped.", ["T1190", "T1530"], ["elasticsearch"]],
    11211: ["Memcached", "Cache. Used for amplification attacks.", ["T1498"], ["memcache"]],
    27017: ["MongoDB", "Database. Open instances have been wiped for ransom.", ["T1190", "T1530"], ["mongodb"]]
  };
  var CHECKS = {
    ip: function (v) { return [["VirusTotal", "https://www.virustotal.com/gui/ip-address/" + v], ["AbuseIPDB", "https://www.abuseipdb.com/check/" + v], ["Shodan", "https://www.shodan.io/host/" + v], ["GreyNoise", "https://viz.greynoise.io/ip/" + v], ["Censys", "https://search.censys.io/hosts/" + v], ["urlscan", "https://urlscan.io/ip/" + v], ["Talos", "https://talosintelligence.com/reputation_center/lookup?search=" + v]]; },
    domain: function (v) { return [["VirusTotal", "https://www.virustotal.com/gui/domain/" + v], ["urlscan", "https://urlscan.io/domain/" + v], ["Shodan", "https://www.shodan.io/domain/" + v], ["Talos", "https://talosintelligence.com/reputation_center/lookup?search=" + v], ["crt.sh certificates", "https://crt.sh/?q=" + v]]; }
  };

  /* ---------- parsing the query ---------- */
  function refang(s) { return String(s).trim().replace(/^hxxp/i, "http").replace(/\[\.\]|\(\.\)|\[dot\]/gi, ".").replace(/\[:\]/g, ":").replace(/^["'<]+|["'>.,;]+$/g, ""); }
  function isIPv4(s) { var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s); return !!m && m.slice(1).every(function (x) { return +x <= 255; }); }
  function isIPv6(s) { return /^[0-9a-f:]+$/i.test(s) && s.indexOf(":") >= 0 && s.split(":").length >= 3 && s.length <= 45; }
  function classify(raw) {
    var s = refang(raw), m;
    if (!s) return { type: "empty" };
    if (/^CVE-\d{4}-\d{4,}$/i.test(s)) return { type: "cve", v: s.toUpperCase() };
    if (/^T\d{4}(\.\d{3})?$/i.test(s)) return { type: "tech", v: s.toUpperCase() };
    if ((m = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(s)) && isIPv4(m[1])) return { type: "ip", v: m[1], port: +m[2] };
    if (isIPv4(s)) return { type: "ip", v: s };
    if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(s) && isIPv4(s.split("/")[0])) return { type: "cidr", v: s };
    if (isIPv6(s)) return { type: "ip", v: s.toLowerCase() };
    if ((m = /^(?:port\s*)?(\d{1,5})$/i.exec(s)) && +m[1] > 0 && +m[1] < 65536) return { type: "port", v: +m[1] };
    if (/^https?:\/\//i.test(s)) { try { var u = new URL(s); return { type: "url", v: s, host: u.hostname.toLowerCase() }; } catch (e) { } }
    if (/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(s)) return { type: "domain", v: s.toLowerCase() };
    return { type: "text", v: String(raw).trim() };
  }
  function ipInt(ip) { var p = ip.split(".").map(Number); return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]; }
  function inCidr(ip, cidr) { var a = cidr.split("/"), bits = +a[1], mask = bits === 0 ? 0 : (~((1 << (32 - bits)) - 1)) >>> 0; return ((ipInt(ip) & mask) >>> 0) === ((ipInt(a[0]) & mask) >>> 0); }

  function loadLookup() {
    if (LK) return Promise.resolve(LK);
    if (LKP) return LKP;
    LKP = fetch("data/lookup.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) {
      LK = { sets: {}, cidr: j.cidr || [], urls: j.url || [], level: j.ipsum_level || {}, kinds: j.kinds || {} };
      Object.keys(j.ip || {}).forEach(function (f) { var s = {}; j.ip[f].forEach(function (x) { s[x] = 1; }); LK.sets[f] = s; });
      return LK;
    }).catch(function () { LK = { sets: {}, cidr: [], urls: [], level: {}, kinds: {}, missing: true }; return LK; });
    return LKP;
  }
  function getJson(url, ms) {
    var ctl = new AbortController(), t = setTimeout(function () { ctl.abort(); }, ms || 9000);
    return fetch(url, { signal: ctl.signal, headers: { Accept: "application/json, application/dns-json" } }).then(function (r) { clearTimeout(t); return r.status === 404 ? { _none: 1 } : r.json(); }).catch(function () { clearTimeout(t); return { _err: 1 }; });
  }

  /* ---------- small builders ---------- */
  function sev(b) { return '<span class="sev ' + esc(b) + '">' + esc(b) + "</span>"; }
  function card(title, body, note) { return '<div class="card"><header><h2>' + title + "</h2>" + (note ? '<span class="muted">' + note + "</span>" : "") + "</header>" + body + "</div>"; }
  function ext(href, text) { return '<a class="btn" href="' + esc(href) + '" target="_blank" rel="noopener noreferrer">' + esc(text) + "</a>"; }
  function kv(rows) { return rows.filter(function (r) { return r[1] !== "" && r[1] != null; }).map(function (r) { return '<div class="gap"><span class="muted" style="min-width:120px">' + esc(r[0]) + '</span><b style="flex:1;font-weight:500;word-break:break-word">' + r[1] + "</b></div>"; }).join(""); }
  function newsList(l) { return l.length ? l.slice(0, 6).map(function (n) { return '<div class="rule"><b><a href="' + esc(n.u) + '" target="_blank" rel="noopener noreferrer">' + esc(n.t) + '</a></b><span class="muted">' + esc(n.d.slice(0, 10)) + "</span></div>"; }).join("") : '<p class="muted">No story in the last two weeks mentions it.</p>'; }
  function mentions(D, needle) { var n = needle.toLowerCase(); return (D.news.items || []).filter(function (i) { return (i.t + " " + i.x).toLowerCase().indexOf(n) >= 0; }); }
  function kqlFor(ip) { return "// Any connection to or from " + ip + "\nDeviceNetworkEvents\n| where RemoteIP == \"" + ip + "\" or LocalIP == \"" + ip + "\"\n| summarize Connections=count(), First=min(Timestamp), Last=max(Timestamp) by DeviceName, RemotePort, InitiatingProcessFileName\n| order by Connections desc"; }
  function pre(t) { return '<pre class="code"><code>' + esc(t) + "</code></pre>"; }

  /* ---------- IP ---------- */
  function ipPage(c, ctx) {
    var D = ctx.D, ip = c.v, view = ctx.view, v4 = isIPv4(ip);
    var scored = D.iocs.filter(function (i) { return i.t === "ip" && i.v === ip; })[0];
    view.innerHTML = head("IP address", ip, c) + '<div id="lk-verdict"></div><div class="grid g2 mt"><div id="lk-feeds"></div><div id="lk-net">' + card("Network", '<p class="muted">Looking up owner and location…</p>') + '</div></div><div class="grid g2 mt"><div id="lk-ports">' + card("Open ports", '<p class="muted">Asking Shodan InternetDB…</p>') + '</div><div id="lk-news"></div></div><div class="mt" id="lk-more"></div>';

    loadLookup().then(function (L) {
      var hits = [];
      Object.keys(L.sets).forEach(function (f) { if (L.sets[f][ip]) hits.push({ f: f, level: f === "ipsum" ? L.level[ip] : null }); });
      var drop = v4 ? L.cidr.filter(function (cd) { return inCidr(ip, cd); }) : [];
      if (drop.length) hits.push({ f: "spamhaus_drop", cidr: drop[0] });
      var strong = hits.some(function (h) { return h.f === "feodo" || h.f === "spamhaus_drop"; });
      var score = scored ? scored.s : 0;
      var verdict = (strong || score >= 75 || hits.length >= 3) ? "malicious" : hits.length ? "suspicious" : "clean";
      var label = { malicious: "Malicious", suspicious: "Suspicious", clean: "Not listed" }[verdict];
      var why = hits.map(function (h) { return reason(h, scored, L); });
      var color = { malicious: "critical", suspicious: "medium", clean: "low" }[verdict];
      $("lk-verdict").innerHTML = '<div class="card"><div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap"><span class="sev ' + color + '" style="font-size:15px;padding:8px 14px">' + label + '</span><div style="flex:1;min-width:240px"><b style="font-size:17px">' +
        (hits.length ? "Listed on " + hits.length + " of " + Object.keys(L.kinds).length + " feeds KRYPTIK reads" : "Not on any of the " + Object.keys(L.kinds).length + " feeds KRYPTIK reads") + "</b>" +
        '<div class="muted" style="margin-top:4px">' + (hits.length ? esc(why.join(" ")) : "That does not make it safe. These are public blocklists, so a new or targeted address will not be on them. Check the open ports and network owner below, then the outside services.") + "</div></div>" +
        (scored ? '<a class="btn pri" href="#/iocs" data-ioc="ip|' + esc(ip) + '">Open score and hunt queries</a>' : "") + "</div></div>";
      $("lk-feeds").innerHTML = card("Feed by feed", Object.keys(L.kinds).map(function (f) {
        var h = hits.filter(function (x) { return x.f === f; })[0];
        return '<div class="rule"><b>' + esc(L.kinds[f].name) + '</b><span class="muted" style="flex:1 1 100%;order:3;font-weight:400">' + esc(L.kinds[f].kind) + "</span>" + (h ? '<span class="sev critical">listed</span>' : '<span class="muted">not listed</span>') + "</div>";
      }).join("") + (scored ? kv([["Score", esc(scored.s) + " " + sev(scored.b)], ["First seen", esc(scored.f)], ["Last seen", esc(scored.l)], ["Malware family", esc((scored.m || {}).malware || "")], ["Botnet port", esc((scored.m || {}).port || "")]]) : ""));
    });

    var geo = v4 || true ? getJson("https://ipwho.is/" + encodeURIComponent(ip)) : null;
    geo.then(function (g) {
      var el = $("lk-net"); if (!el) return;
      if (!g || g._err || g.success === false) { el.innerHTML = card("Network", '<p class="muted">Owner and location could not be loaded right now.</p>'); return; }
      var cn = g.connection || {};
      el.innerHTML = card("Network", kv([["Country", esc((g.flag && g.flag.emoji ? g.flag.emoji + " " : "") + (g.country || ""))], ["Region and city", esc([g.region, g.city].filter(Boolean).join(", "))], ["Network", cn.asn ? "AS" + esc(cn.asn) + " " + esc(cn.org || "") : ""], ["Provider", esc(cn.isp || "")], ["Provider site", esc(cn.domain || "")], ["Type", esc(cn.type || "")], ["Time zone", esc((g.timezone || {}).id || "")]]) + '<p class="muted" style="margin-top:10px">Location comes from ipwho.is and is approximate.</p>');
    });

    getJson("https://internetdb.shodan.io/" + encodeURIComponent(ip)).then(function (s) {
      var el = $("lk-ports"); if (!el) return;
      if (!s || s._err) { el.innerHTML = card("Open ports", '<p class="muted">Shodan InternetDB did not answer. Try again, or open Shodan below.</p>'); return; }
      if (s._none) { el.innerHTML = card("Open ports", '<p>Shodan has no scan data for this address.</p><p class="muted">That does not mean nothing is open. It only means Shodan has not recorded a service here. Try Censys or Shodan directly below.</p>', "Shodan InternetDB"); return; }
      var ports = (s.ports || []).filter(function (p) { return typeof p === "number"; }).sort(function (a, b) { return a - b; });
      var body = '<div class="tags" style="margin-bottom:12px">' + ports.map(function (p) { var k = PORTS[p]; return '<a class="pill' + (c.port === p ? " on" : "") + '" href="#/lookup/' + p + '">' + p + (k ? " " + esc(k[0]) : "") + "</a>"; }).join("") + "</div>";
      body += ports.filter(function (p) { return PORTS[p]; }).map(function (p) { var k = PORTS[p]; return '<div class="rule"><b>' + p + " " + esc(k[0]) + '</b><span class="muted" style="flex:1 1 100%;order:3;font-weight:400">' + esc(k[1]) + "</span></div>"; }).join("");
      body += kv([["Hostnames", (s.hostnames || []).slice(0, 8).map(esc).join(", ")], ["Software (CPE)", (s.cpes || []).slice(0, 8).map(esc).join(", ")], ["Tags", (s.tags || []).map(function (t) { return '<span class="pill">' + esc(t) + "</span>"; }).join(" ")]]);
      var vulns = (s.vulns || []).filter(function (x) { return /^CVE-\d{4}-\d{4,}$/.test(x); });
      if (vulns.length) body += '<h4 style="margin:14px 0 6px">Vulnerabilities Shodan links to this host</h4>' + vulns.slice(0, 30).map(function (id) { var k = ctx.IDX.kev[id]; return '<a class="pill" href="#/vulns/' + id + '" style="margin:0 6px 6px 0;display:inline-block">' + id + (k ? " · exploited" : "") + "</a>"; }).join("");
      el.innerHTML = card("Open ports", body, ports.length + " found · Shodan InternetDB");
      if (ports.length) {
        var techs = {}; ports.forEach(function (p) { (PORTS[p] || [0, 0, []])[2].forEach(function (t) { techs[t] = 1; }); });
        var tl = Object.keys(techs).filter(function (t) { return ctx.IDX.tech[t]; });
        if (tl.length) $("lk-more").innerHTML = card("Attack techniques these ports invite", '<div class="tags">' + tl.map(function (t) { return '<a class="pill" href="#/hunts/' + t + '">' + t + " " + esc(ctx.IDX.tech[t].name) + "</a>"; }).join("") + "</div>", "from the open ports");
      }
    });

    var nl = mentions(D, ip);
    $("lk-news").innerHTML = card("In the news", newsList(nl));
    var more = $("lk-more");
    more.insertAdjacentHTML("beforeend", '<div class="grid g2 mt"><div class="card"><header><h2>Find it in your logs</h2><span class="muted">Microsoft Sentinel KQL</span></header>' + pre(kqlFor(ip)) + '</div><div class="card"><header><h2>Check it elsewhere</h2><span class="muted">opens another site</span></header><div class="filters">' + CHECKS.ip(encodeURIComponent(ip)).map(function (l) { return ext(l[1], l[0]); }).join("") + "</div></div></div>");
  }
  function reason(h, scored, L) {
    var m = scored && scored.m || {};
    switch (h.f) {
      case "feodo": return "Feodo Tracker lists it as a botnet command and control server" + (m.malware ? " (" + m.malware + ")" : "") + ".";
      case "spamhaus_drop": return "It sits inside " + (h.cidr || "a netblock") + ", which Spamhaus DROP lists as hijacked or run by criminals.";
      case "openphish": return "OpenPhish lists it for phishing.";
      case "ipsum": return "IPsum has it on " + (h.level || "several") + " public blocklists, usually scanning, brute force or malware.";
      case "et_compromised": return "Emerging Threats lists it as a compromised host.";
      case "blocklist_de": return "blocklist.de received attack reports from it, such as SSH, mail or web brute force.";
    }
    return "";
  }
  function $(id) { return document.getElementById(id); }
  function head(kind, value, c) {
    return '<div class="ph"><h1 class="mono" style="font-size:clamp(26px,4vw,40px);word-break:break-all;text-transform:none">' + esc(value) + '</h1><p>' + esc(kind) + (c && c.port ? ", port " + c.port : "") + ". " + (c && c.port ? '<a href="#/lookup/' + c.port + '">What port ' + c.port + " is</a>. " : "") + '</p></div>';
  }

  /* ---------- domain and URL ---------- */
  function domainPage(c, ctx) {
    var D = ctx.D, host = c.host || c.v, view = ctx.view;
    view.innerHTML = head(c.type === "url" ? "URL" : "Domain", c.type === "url" ? c.v.replace(/^http/i, "hxxp").replace(/\./g, "[.]") : host, null) + '<div id="lk-verdict"></div><div class="grid g2 mt"><div id="lk-dns">' + card("Where it points", '<p class="muted">Asking Cloudflare DNS…</p>') + '</div><div id="lk-news"></div></div><div class="mt" id="lk-more"></div>';
    loadLookup().then(function (L) {
      var exact = L.urls.filter(function (u) { return c.type === "url" && u.toLowerCase() === c.v.toLowerCase(); }).length;
      var onHost = L.urls.filter(function (u) { try { return new URL(u).hostname.toLowerCase() === host; } catch (e) { return false; } });
      var bad = exact || onHost.length;
      $("lk-verdict").innerHTML = '<div class="card"><div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap"><span class="sev ' + (bad ? "critical" : "low") + '" style="font-size:15px;padding:8px 14px">' + (bad ? "Malicious" : "Not listed") + '</span><div style="flex:1;min-width:240px"><b style="font-size:17px">' +
        (bad ? "OpenPhish lists " + (exact ? "this exact URL" : onHost.length + " phishing URL" + (onHost.length > 1 ? "s" : "") + " on this host") : "Not on the phishing feed KRYPTIK reads") + '</b><div class="muted" style="margin-top:4px">' + (bad ? "OpenPhish is a community feed of live phishing pages." : "KRYPTIK only reads one URL feed (OpenPhish), so use the outside services below for a proper reputation check.") + "</div></div></div></div>";
    });
    getJson("https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(host) + "&type=A").then(function (d) {
      var el = $("lk-dns"); if (!el) return;
      var ips = ((d && d.Answer) || []).filter(function (a) { return a.type === 1 && isIPv4(a.data); }).map(function (a) { return a.data; });
      el.innerHTML = card("Where it points", ips.length ? '<div class="tags">' + ips.map(function (i) { return '<a class="pill" href="#/lookup/' + esc(i) + '">' + esc(i) + "</a>"; }).join("") + '</div><p class="muted" style="margin-top:10px">Open an address to see its open ports and reputation.</p>' : '<p class="muted">' + (d && d._err ? "DNS lookup failed." : "No address records. The domain may not exist or may have been taken down.") + "</p>", "Cloudflare DNS");
    });
    $("lk-news").innerHTML = card("In the news", newsList(mentions(D, host)));
    $("lk-more").innerHTML = '<div class="card"><header><h2>Check it elsewhere</h2><span class="muted">opens another site</span></header><div class="filters">' + CHECKS.domain(encodeURIComponent(host)).map(function (l) { return ext(l[1], l[0]); }).join("") + "</div></div>";
  }

  /* ---------- CIDR ---------- */
  function cidrPage(c, ctx) {
    ctx.view.innerHTML = head("Network range", c.v, null) + '<div id="lk-verdict" class="mt"></div>';
    loadLookup().then(function (L) {
      var base = c.v.split("/")[0], hit = L.cidr.filter(function (cd) { return inCidr(base, cd) || inCidr(cd.split("/")[0], c.v); });
      $("lk-verdict").innerHTML = card("Spamhaus DROP", hit.length ? '<span class="sev critical">listed</span> <span class="mono">' + hit.map(esc).join(", ") + '</span><p class="muted" style="margin-top:8px">Hijacked or criminal netblock. Block it at the edge.</p>' : '<p class="muted">Not inside a Spamhaus DROP range.</p>');
    });
  }

  /* ---------- port ---------- */
  function portPage(c, ctx) {
    var D = ctx.D, p = c.v, k = PORTS[p];
    var tl = k ? k[2].filter(function (t) { return ctx.IDX.tech[t]; }) : [];
    var kev = k && k[3].length ? D.kev.filter(function (v) { var t = (v.name + " " + v.product).toLowerCase(); return k[3].some(function (w) { return t.indexOf(w) >= 0; }); }).slice(0, 12) : [];
    ctx.view.innerHTML = head("Port", String(p), null).replace("<p>Port. </p>", "<p>" + (k ? esc(k[0]) : "No common service on record") + "</p>") +
      '<div class="grid g2 mt">' + card("What it is", k ? "<p>" + esc(k[1]) + "</p>" : '<p class="muted">KRYPTIK keeps notes on the ports attackers use most. This one is not in that list. Try Shodan to see what runs on it across the internet.</p><div class="filters"><a class="btn" target="_blank" rel="noopener noreferrer" href="https://www.shodan.io/search?query=port%3A' + p + '">Shodan search for port ' + p + "</a></div>") +
      card("Attack techniques", tl.length ? '<div class="tags">' + tl.map(function (t) { return '<a class="pill" href="#/hunts/' + t + '">' + t + " " + esc(ctx.IDX.tech[t].name) + "</a>"; }).join("") + "</div>" : '<p class="muted">None mapped.</p>') + "</div>" +
      (kev.length ? '<div class="card mt"><header><h2>Exploited vulnerabilities in this service</h2><span class="muted">CISA KEV, matched by product name</span></header>' + kev.map(function (v) { return '<div class="rule"><span class="mono"><a href="#/vulns/' + esc(v.id) + '">' + esc(v.id) + "</a></span><b>" + esc(v.name || v.product) + '</b><span class="muted">' + esc(v.vendor) + "</span></div>"; }).join("") + "</div>" : "");
  }

  /* ---------- everything else: grouped results ---------- */
  function textPage(c, ctx) {
    var D = ctx.D, IDX = ctx.IDX, q = c.v.toLowerCase(), toks = q.split(/\s+/).filter(Boolean);
    var hit = function (s) { return toks.every(function (t) { return s.indexOf(t) >= 0; }); };
    var acts = D.actors.filter(function (a) { return hit([a.name].concat(a.aliases).join(" ").toLowerCase()); }).slice(0, 12);
    var actByInd = D.actors.filter(function (a) { return acts.indexOf(a) < 0 && hit((a.origin + " " + a.industries.map(function (x) { return x[0]; }).join(" ") + " " + a.motives.join(" ")).toLowerCase()); }).slice(0, 12);
    var vulns = D.kev.filter(function (v) { return hit((v.id + " " + v.name + " " + v.vendor + " " + v.product).toLowerCase()); }).slice(0, 12);
    var techs = D.techniques.filter(function (t) { return hit((t.id + " " + t.name).toLowerCase()); }).slice(0, 12);
    var news = (D.news.items || []).filter(function (n) { return hit((n.t + " " + n.x + " " + (n.co || []).join(" ") + " " + (n["in"] || []).join(" ")).toLowerCase()); });
    var inds = D.iocs.filter(function (i) { return i.v.toLowerCase().indexOf(q) >= 0; }).slice(0, 10);
    var empty = !(acts.length || actByInd.length || vulns.length || techs.length || news.length || inds.length);
    var out = '<div class="ph"><h1 style="text-transform:none">Results for “' + esc(c.v) + '”</h1><p>Searched actors, vulnerabilities, techniques, indicators and the last two weeks of news. Country and industry names match the tags on stories.</p></div>';
    if (empty) out += '<div class="card"><div class="empty">Nothing matches. Try an IP address, a domain, a CVE, a technique ID like T1059, or a group name like APT29.</div></div>';
    if (acts.length) out += '<div class="card mt"><header><h2>Threat actors</h2></header>' + acts.map(function (a) { return '<div class="rule"><b><a href="#/actors/' + esc(a.id) + '">' + esc(a.name) + '</a></b><span class="muted">' + esc(a.aliases.slice(0, 3).join(", ")) + " · " + esc(a.origin) + "</span></div>"; }).join("") + "</div>";
    if (actByInd.length) out += '<div class="card mt"><header><h2>Actors linked to this origin, industry or motive</h2></header>' + actByInd.map(function (a) { return '<div class="rule"><b><a href="#/actors/' + esc(a.id) + '">' + esc(a.name) + '</a></b><span class="muted">' + esc(a.origin) + " · " + esc(a.industries.slice(0, 3).map(function (x) { return x[0]; }).join(", ")) + "</span></div>"; }).join("") + "</div>";
    if (vulns.length) out += '<div class="card mt"><header><h2>Exploited vulnerabilities</h2></header>' + vulns.map(function (v) { return '<div class="rule"><span class="mono"><a href="#/vulns/' + esc(v.id) + '">' + esc(v.id) + "</a></span><b>" + esc(v.name || v.product) + '</b><span class="muted">' + esc(v.vendor) + "</span></div>"; }).join("") + "</div>";
    if (techs.length) out += '<div class="card mt"><header><h2>ATT&amp;CK techniques</h2></header>' + techs.map(function (t) { return '<div class="rule"><span class="mono"><a href="#/hunts/' + esc(t.id) + '">' + esc(t.id) + "</a></span><b>" + esc(t.name) + '</b><span class="muted">' + t.actors + " actors</span></div>"; }).join("") + "</div>";
    if (inds.length) out += '<div class="card mt"><header><h2>Indicators</h2></header>' + inds.map(function (i) { return '<div class="rule"><span class="mono"><a href="#/iocs" data-ioc="' + esc(i.t + "|" + i.v) + '">' + esc(i.t === "url" ? i.v.replace(/^http/i, "hxxp") : i.v) + "</a></span>" + sev(i.b) + "</div>"; }).join("") + "</div>";
    if (news.length) out += '<div class="card mt"><header><h2>News</h2><span class="muted">' + news.length + " stories</span></header>" + news.slice(0, 25).map(function (n) {
      return '<div class="rule"><b><a href="' + esc(n.u) + '" target="_blank" rel="noopener noreferrer">' + esc(n.t) + '</a></b><span class="muted">' + esc((n.co || []).concat(n["in"] || []).join(" · ")) + " " + esc(n.d.slice(0, 10)) + "</span></div>";
    }).join("") + "</div>";
    ctx.view.innerHTML = out;
  }

  function render(q, ctx) {
    var c = classify(q);
    switch (c.type) {
      case "cve": location.replace("#/vulns/" + c.v); return;
      case "tech": location.replace("#/hunts/" + c.v); return;
      case "ip": return ipPage(c, ctx);
      case "cidr": return cidrPage(c, ctx);
      case "port": return portPage(c, ctx);
      case "url": case "domain": return domainPage(c, ctx);
      case "text": return textPage(c, ctx);
    }
    ctx.view.innerHTML = '<div class="ph"><h1>Look something up</h1><p>Type an IP address, a domain, a URL, a port, a CVE, a technique, a group name or any words into the search box.</p></div>';
  }
  window.Lookup = { render: render, classify: classify };
})();
