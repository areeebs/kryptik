/* KRYPTIK Quick Check engine. Pure logic, no DOM, no chrome.* calls, so it runs in the popup and in Node tests.
   It never contacts the thing you check. It only asks public services about it (see NOTES.md, Privacy). */
(function (G) {
  "use strict";

  var PORT_NAMES = { 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 111: "rpcbind", 135: "MS RPC", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle", 2375: "Docker", 3306: "MySQL", 3389: "RDP", 5432: "Postgres", 5900: "VNC", 6379: "Redis", 8080: "HTTP alt", 8443: "HTTPS alt", 9200: "Elasticsearch", 27017: "MongoDB" };
  var RISKY_PORTS = { 23: 1, 445: 1, 3389: 1, 5900: 1, 2375: 1, 6379: 1, 9200: 1, 27017: 1, 1433: 1, 139: 1, 135: 1 };
  // Same lists KRYPTIK's own blocklist tool uses (docs/js/osint3.js). Spamhaus is left out: it refuses shared public DNS.
  var DNSBL = [["bl.spamcop.net", "SpamCop"], ["dnsbl.dronebl.org", "DroneBL"], ["psbl.surriel.com", "Passive Spam Block List"], ["all.s5h.net", "s5h.net"], ["dnsbl-1.uceprotect.net", "UCEPROTECT 1"]];
  var SHORT = "bit.ly,tinyurl.com,t.co,goo.gl,ow.ly,is.gd,buff.ly,rebrand.ly,cutt.ly,shorturl.at,tiny.cc,rb.gy".split(",");
  var BADTLD = "zip,mov,top,xyz,click,tk,ml,ga,cf,gq,icu,cyou,rest,support,country,work,live".split(",");

  /* ---------- parsing ---------- */
  function isIPv4(s) {
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
    return !!m && m.slice(1).every(function (x) { return +x <= 255; });
  }
  function isIPv6(s) { return s.indexOf(":") > -1 && /^[0-9a-f:.]+$/i.test(s) && /^[0-9a-f:]*:[0-9a-f:.]*$/i.test(s) && s.split(":").length >= 3 && s.split(":").length <= 9; }
  function isDomain(s) { return /^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(s) && s.length <= 253 && /[a-z]{2,}$|xn--/i.test(s.split(".").pop()); }

  function isPrivateAddr(ip) {
    return /^(10\.|127\.|192\.168\.|169\.254\.|0\.|22[4-9]\.|23\d\.|24\d\.|25[0-5]\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip) || /^(::1?$|fe[89ab][0-9a-f]:|f[cd][0-9a-f]{2}:|::ffff:)/i.test(ip);
  }
  // Accepts an IP, domain or URL, including defanged forms such as hxxp://evil[.]com
  function parseInput(raw) {
    var p = parseInner(raw);
    if (p && p.ip && isPrivateAddr(p.ip)) return { error: "That is a private or reserved address. Public databases know nothing about it, and it is not sent anywhere." };
    return p;
  }
  function parseInner(raw) {
    var s = String(raw == null ? "" : raw).trim(), v6p = /^\[([0-9a-f:.]+)\]:\d{1,5}$/i.exec(s); if (v6p) s = v6p[1];
    s = s.replace(/^["'<(\[]+|["'>)\],.;]+$/g, "");
    if (!s) return { error: "Enter an IP, domain, URL, email, CVE ID or file hash." };
    s = s.replace(/hxxp/i, "http").replace(/\[\.\]|\(\.\)|\[dot\]/gi, ".").replace(/\[:\]/g, ":").replace(/\[@\]|\[at\]/gi, "@");
    s = s.replace(/^mailto:/i, "");
    if (/\s/.test(s)) return { error: "Enter one value at a time. To check many, use the Bulk tab." };
    var v6port = /^\[([0-9a-f:.]+)\]:\d{1,5}$/i.exec(s); if (v6port) s = v6port[1];
    if (/^CVE-\d{4}-\d{4,}$/i.test(s)) return { type: "cve", id: s.toUpperCase(), host: s.toUpperCase() };
    if (/^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i.test(s)) return { type: "hash", hash: s.toLowerCase(), host: s.toLowerCase() };
    var em = /^[^\s@\/:?#]+@((?:[a-z0-9-]+\.)+[a-z]{2,})$/i.exec(s);
    if (em) return { type: "email", email: s.toLowerCase(), host: em[1].toLowerCase() };
    if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(s)) return { error: "Network ranges are not supported. Enter a single IP address." };
    if (/^[\d.]+$/.test(s) && !isIPv4(s)) return { error: "That is not a valid IPv4 address." };
    var bare = s.replace(/^\[|\]$/g, "");
    if (isIPv4(s)) return { type: "ip", host: s, ip: s, v: 4 };
    if (isIPv6(bare)) return { type: "ip", host: bare.toLowerCase(), ip: bare.toLowerCase(), v: 6 };
    var hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(s), u;
    if (hasScheme && !/^https?:\/\//i.test(s)) return { error: "Only http and https links can be checked." };
    var looksUrl = hasScheme || /[\/?#@]/.test(s);
    try { u = new URL(hasScheme ? s : "http://" + s); } catch (e) { return { error: "That does not look like an IP, domain or URL." }; }
    var host = u.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
    if (isIPv4(host)) return looksUrl ? { type: "url", host: host, ip: host, v: 4, url: u.href, u: u } : { type: "ip", host: host, ip: host, v: 4 };
    if (host.indexOf(":") > -1 && isIPv6(host)) return { type: "url", host: host, ip: host, v: 6, url: u.href, u: u };
    if (!isDomain(host)) return { error: "That does not look like an IP, domain or URL." };
    if (looksUrl) return { type: "url", host: host, url: u.href, u: u };
    return { type: "domain", host: host.replace(/^www\./, "") };
  }

  /* ---------- URL heuristics (same rules as the KRYPTIK URL analyzer, docs/js/osint2.js) ---------- */
  function urlFlags(p) {
    var u = p.u, host = p.host, flags = [], tld = host.split(".").pop();
    if (/^xn--|\.xn--/.test(host)) flags.push(["high", "Punycode host, which can hide look-alike characters."]);
    if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) flags.push(["high", "The link uses a raw IP address instead of a name."]);
    var authority = u.href.split("?")[0].replace(/^[a-z]+:\/\//i, "").split("/")[0];
    if (/@/.test(authority) || u.username) flags.push(["high", "The link contains an @ sign, which can disguise the real destination."]);
    if (SHORT.indexOf(host) >= 0) flags.push(["medium", "A link shortener. The real destination is hidden."]);
    if (BADTLD.indexOf(tld) >= 0) flags.push(["medium", "The ending ." + tld + " is cheap and often abused."]);
    if (host.split(".").length > 4) flags.push(["medium", "Many subdomain levels, a common phishing pattern."]);
    if (u.href.length > 120) flags.push(["low", "A very long link."]);
    if (u.protocol === "http:") flags.push(["low", "Not encrypted (http)."]);
    if (/login|verify|secure|account|update|wallet|password/i.test(u.pathname + host)) flags.push(["low", "Contains words often used in phishing, such as login or verify."]);
    return flags;
  }

  /* ---------- network helpers ---------- */
  function ipToInt(ip) { var p = ip.split(".").map(Number); return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]; }
  function inCidr(ip, cidr) {
    var m = String(cidr).split("/"), b = m[1] == null ? 32 : +m[1];
    if (!isIPv4(m[0]) || !(b >= 0 && b <= 32)) return false;
    if (b === 0) return true;
    var mask = (~((1 << (32 - b)) - 1)) >>> 0;
    return ((ipToInt(ip) & mask) >>> 0) === ((ipToInt(m[0]) & mask) >>> 0);
  }
  function makeGet(fetchFn, timeoutMs) {
    return function (url) {
      var ctl = typeof AbortController !== "undefined" ? new AbortController() : null, t = ctl && setTimeout(function () { ctl.abort(); }, timeoutMs || 9000);
      return fetchFn(url, ctl ? { signal: ctl.signal, credentials: "omit", cache: "no-store" } : {}).then(function (r) { clearTimeout(t); return r; }, function (e) { clearTimeout(t); throw e; });
    };
  }

  function dnsA(get, name) {
    return get("https://dns.google/resolve?name=" + encodeURIComponent(name) + "&type=A").then(function (r) { return r.json(); }).then(function (j) {
      return { status: j.Status, ips: (j.Answer || []).filter(function (a) { return a.type === 1; }).map(function (a) { return a.data; }) };
    }).catch(function () { return null; });
  }
  function dnsbl(get, ip) {
    var rev = ip.split(".").reverse().join(".");
    return Promise.all(DNSBL.map(function (z) {
      return get("https://dns.google/resolve?name=" + rev + "." + z[0] + "&type=A").then(function (r) { return r.json(); }).then(function (j) {
        var codes = (j.Answer || []).filter(function (a) { return a.type === 1 && /^127\./.test(a.data); }).map(function (a) { return a.data; });
        // 127.255.255.x is how lists say "I refuse queries from public resolvers", not a real listing.
        var real = codes.filter(function (c) { return !/^127\.255\.255\./.test(c); });
        return { name: z[1], listed: real.length > 0, refused: codes.length > 0 && !real.length };
      }).catch(function () { return { name: z[1], failed: true }; });
    }));
  }
  function internetDb(get, ip) {
    return get("https://internetdb.shodan.io/" + encodeURIComponent(ip)).then(function (r) {
      if (r.status === 404) return { none: true, ports: [], vulns: [], tags: [] };
      if (!r.ok) throw 0;
      return r.json();
    }).catch(function () { return null; });
  }
  function ipwho(get, ip) {
    return get("https://ipwho.is/" + encodeURIComponent(ip)).then(function (r) { return r.json(); }).then(function (g) { return g && g.success !== false ? g : null; }).catch(function () { return null; });
  }
  function ptr(get, ip) {
    return get("https://dns.google/resolve?name=" + ip.split(".").reverse().join(".") + ".in-addr.arpa&type=PTR").then(function (r) { return r.json(); }).then(function (j) {
      var a = (j.Answer || []).filter(function (x) { return x.type === 12; })[0]; return a ? String(a.data).replace(/\.$/, "") : "";
    }).catch(function () { return ""; });
  }
  function rdapAge(get, domain, nowMs) {
    var url = "https://rdap.org/domain/" + encodeURIComponent(domain);
    function ask(retry) { return get(url).then(function (r) {
      if (r.status === 429 && retry) return new Promise(function (res) { setTimeout(res, 1500); }).then(function () { return ask(false); });
      return r; }); }
    return ask(true).then(function (r) { if (r.status === 404) return { __none: true }; if (!r.ok) throw 0; return r.json(); }).then(function (j) {
      if (j.__none) return { unknown: true, unsupported: true };
      var ev = {}; (j.events || []).forEach(function (e) { ev[e.eventAction] = e.eventDate; });
      var registrar = ""; (j.entities || []).forEach(function (e) { if ((e.roles || []).indexOf("registrar") >= 0 && e.vcardArray) (e.vcardArray[1] || []).forEach(function (v) { if (v[0] === "fn") registrar = v[3]; }); });
      var info = { registrar: registrar, expires: ev.expiration ? ev.expiration.slice(0, 10) : "", changed: ev["last changed"] ? ev["last changed"].slice(0, 10) : "",
        ns: (j.nameservers || []).map(function (n) { return String(n.ldhName || "").toLowerCase(); }).filter(Boolean).slice(0, 4), status: (j.status || []).slice(0, 3) };
      var t = ev.registration ? Date.parse(ev.registration) : NaN;
      if (isNaN(t)) { info.unknown = true; return info; }
      info.created = ev.registration.slice(0, 10); info.days = Math.floor((nowMs - t) / 86400000);
      return info;
    }).catch(function () { return null; });
  }
  function netintel(get, url) {
    if (!url) return Promise.resolve(null);
    return get(url).then(function (r) { if (!r.ok) throw 0; return r.json(); }).catch(function () { return null; });
  }
  // VPN, proxy and relay detection. "published" means the operator or Tor Project publishes the list; "likely" is a hint only.
  var VPN_BRANDS = /(nord ?vpn|nord security|express ?vpn|surfshark|proton ?(vpn|ag)|mullvad|windscribe|cyberghost|ipvanish|tunnelbear|private internet access|hide\.me|hotspot shield|hidemyass|purevpn|vyprvpn|opera software|surfeasy)/i;
  function anonymizers(ranges, tags, net) {
    var out = [], r = ranges.join(" ");
    if (/Tor exit/.test(r)) out.push({ kind: "Tor exit node", basis: "Tor Project's published list", sure: true });
    if (/iCloud Private Relay/.test(r)) out.push({ kind: "Apple iCloud Private Relay", basis: "Apple's published ranges", sure: true });
    if (/Tor entry relay/.test(r)) out.push({ kind: "Tor entry (guard) relay", basis: "Tor Project's relay list", sure: true });
    ranges.forEach(function (x) { if (/ server$/.test(x) && /VPN|Private Internet Access/.test(x)) out.push({ kind: x, basis: "the provider's own server list", sure: true }); });
    var named = out.some(function (a) { return /VPN|Private Internet Access|Private Relay/.test(a.kind); });
    (tags || []).forEach(function (t) { if (!named && /^(vpn|proxy)$/i.test(t)) out.push({ kind: t.toUpperCase() + " server", basis: "Shodan tag, not confirmed", sure: false }); });
    var text = net ? [net.org, net.isp, net.domain].join(" ") : "", m = VPN_BRANDS.exec(text);
    if (m) out.push({ kind: "Network owned by " + m[1], basis: "network owner name, a hint only", sure: false });
    return out;
  }
  function usageType(ranges) {
    var r = ranges.join(" ");
    if (/Tor exit/.test(r)) return "Tor exit node";
    if (/Tor entry/.test(r)) return "Tor entry relay";
    if (/VPN|Private Internet Access/.test(r)) return "Commercial VPN server";
    if (/iCloud Private Relay/.test(r)) return "Apple iCloud Private Relay (shared by many real users)";
    if (/Cloudflare|Fastly/.test(r)) return "CDN / proxy";
    if (/AWS|Google Cloud|DigitalOcean|Oracle Cloud/.test(r)) return "Data center / cloud (" + ranges.filter(function (x) { return !/Tor/.test(x); }).join(", ") + ")";
    return "";
  }
  function target6(p, ips) { return p.v === 6 ? p.ip : ""; }
  /* Threat feed matches from KRYPTIK's own lookup.json (OpenPhish, Feodo, ET compromised, IPsum, Spamhaus DROP, blocklist.de). */
  function feedMatches(L, p, ips, cdn) {
    var hits = [], sigs = [];
    if (!L) return { hits: hits, sigs: sigs };
    var host = p.host, full = (p.url || "").toLowerCase().replace(/\/$/, "");
    if (!p.ip) {
      var exact = false, hostOnly = false;
      (L.url || []).forEach(function (x) {
        var lx = String(x).toLowerCase().replace(/\/$/, "");
        if (full && lx === full) exact = true;
        else { var m = /^https?:\/\/([^\/:?#]+)/.exec(lx); if (m && m[1] === host) hostOnly = true; }
      });
      if (exact) { hits.push("OpenPhish"); sigs.push(["critical", "This exact URL is in the OpenPhish community phishing feed."]); }
      else if (hostOnly) { hits.push("OpenPhish (host)"); sigs.push(["high", "This host serves URLs listed in the OpenPhish community phishing feed."]); }
    }
    var list = p.ip ? [p.ip] : (cdn ? [] : ips.slice(0, 1));
    list.filter(isIPv4).forEach(function (ip) {
      var who = p.ip ? "This address" : "The server this name points to (" + ip + ")", sev = p.ip ? 0 : 1; // resolved IPs weigh one level less
      function add(level, name, text) { var order = ["low", "medium", "high", "critical"], i = Math.max(0, order.indexOf(level) - sev); hits.push(name); sigs.push([order[i], text]); }
      var ip4 = (L.ip || {});
      if ((ip4.feodo || []).indexOf(ip) >= 0) add("critical", "Feodo", who + " is a known botnet command and control server (abuse.ch Feodo Tracker).");
      if ((ip4.et_compromised || []).indexOf(ip) >= 0) add("high", "ET compromised", who + " is on the Emerging Threats compromised hosts list.");
      var lv = (L.ipsum_level || {})[ip]; if (lv) add(lv >= 3 ? "high" : "medium", "IPsum " + lv, who + " is on " + lv + " public malicious IP list" + (lv === 1 ? "" : "s") + " (IPsum).");
      if ((L.cidr || []).some(function (c) { return inCidr(ip, c); })) add("high", "Spamhaus DROP", who + " sits in a Spamhaus DROP netblock (hijacked or criminal).");
      if ((ip4.blocklist_de || []).indexOf(ip) >= 0) add("low", "blocklist.de", who + " was reported for attacks (blocklist.de).");
    });
    return { hits: hits, sigs: sigs };
  }
  // Certificates seen in public Certificate Transparency logs (via Certspotter). Not the certificate the site serves right now.
  function certInfo(get, host, nowMs) {
    return get("https://api.certspotter.com/v1/issuances?domain=" + encodeURIComponent(host) + "&include_subdomains=false&expand=issuer&expand=dns_names").then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) {
      if (!Array.isArray(j)) throw 0;
      if (!j.length) return { count: 0 };
      var sorted = j.slice().sort(function (a, b) { return Date.parse(b.not_before) - Date.parse(a.not_before); }), last = sorted[0], first = sorted[sorted.length - 1];
      var names = {}; (last.dns_names || []).forEach(function (n) { names[n] = 1; });
      var days = Math.floor((Date.parse(last.not_after) - nowMs) / 86400000);
      return { count: j.length, issuer: (last.issuer && (last.issuer.friendly_name || last.issuer.name)) || "", validFrom: String(last.not_before).slice(0, 10), validTo: String(last.not_after).slice(0, 10), daysLeft: days,
        firstSeen: String(first.not_before).slice(0, 10), names: Object.keys(names).length, wildcard: Object.keys(names).some(function (n) { return n.charAt(0) === "*"; }) };
    }).catch(function () { return null; });
  }
  function registrable(host) { // rough: last two labels, three for common second level endings
    var p = host.split("."); if (p.length <= 2) return host;
    return /^(co|com|org|net|gov|ac|edu)$/.test(p[p.length - 2]) && p[p.length - 1].length === 2 ? p.slice(-3).join(".") : p.slice(-2).join(".");
  }

  /* ---------- main entry ---------- */
  // opts: { fetch, now (ms), netintelUrl }
  function check(input, opts) {
    opts = opts || {};
    var p = typeof input === "string" ? parseInput(input) : input;
    if (p.error) return Promise.resolve({ error: p.error });
    var get = makeGet(opts.fetch || G.fetch.bind(G), opts.timeoutMs), now = opts.now || Date.now();
    var signals = [], notes = [], failed = [];
    function sig(sev, text) { signals.push({ sev: sev, text: text }); }
    var out = { input: p.host, url: p.url || "", type: p.type, host: p.host, ports: [], vulns: [], tags: [], age: null, blocklists: { checked: 0, listed: [], refused: 0, failed: 0 }, network: null, ips: [], signals: signals, notes: notes, failed: failed };

    if (p.type === "url") urlFlags(p).forEach(function (f) { sig(f[0], f[1]); });

    var isIpTarget = !!p.ip, domain = isIpTarget ? null : registrable(p.host);
    var dnsP = isIpTarget ? Promise.resolve({ ips: [p.ip], status: 0 }) : dnsA(get, p.host);
    var ageP = isIpTarget ? Promise.resolve(null) : rdapAge(get, domain, now);
    var niP = opts.getNetintel ? Promise.resolve().then(opts.getNetintel).catch(function () { return null; }) : netintel(get, opts.netintelUrl || (G.KRYPTIK_CONFIG && G.KRYPTIK_CONFIG.netintelUrl));
    var lkP = opts.getLookup ? Promise.resolve().then(opts.getLookup).catch(function () { return null; }) : Promise.resolve(null);

    return Promise.all([dnsP, ageP, niP, lkP]).then(function (r) {
      var dns = r[0], age = r[1], N = r[2], L = r[3];
      if (!isIpTarget) {
        if (!dns) failed.push("DNS (dns.google)");
        else if (dns.status === 3) sig("medium", "The domain does not exist in DNS (NXDOMAIN).");
        else if (!dns.ips.length) notes.push("The name has no IPv4 address record.");
        if (!age) failed.push("domain age (RDAP)");
        else if (age.unknown) { out.whois = age; notes.push(age.unsupported ? "No RDAP registration data is available for this domain ending, so age and registrar are not shown." : "Registration date is hidden for this ending."); }
        else {
          out.age = age; out.whois = age;
          if (age.days != null && age.days < 30) sig("high", "Domain registered only " + age.days + " day" + (age.days === 1 ? "" : "s") + " ago.");
          else if (age.days < 90) sig("medium", "Domain registered " + age.days + " days ago, still very new.");
        }
      }
      var ips = (dns && dns.ips || []).slice(0, 3); out.ips = ips;
      var v4 = ips.filter(isIPv4), first = v4[0] || (p.v === 6 ? null : null);

      // Network ranges (IPv4 only, from KRYPTIK's own data file)
      var ranges = [];
      if (N && first) {
        if ((N.tor || []).indexOf(first) >= 0) { ranges.push("Tor exit node"); sig("high", "This address is a Tor exit node."); }
        var a = (N.aws || []).filter(function (c) { return inCidr(first, c[0]); })[0]; if (a) ranges.push("AWS " + a[1]);
        var g = (N.gcp || []).filter(function (c) { return inCidr(first, c[0]); })[0]; if (g) ranges.push("Google Cloud " + g[1]);
        if ((N.cf || []).some(function (c) { return inCidr(first, c); })) ranges.push("Cloudflare");
        if ((N.icloud || []).some(function (c) { return inCidr(first, c); })) ranges.push("iCloud Private Relay");
        if ((N.do || []).some(function (c) { return inCidr(first, c); })) ranges.push("DigitalOcean");
        if ((N.fastly || []).some(function (c) { return inCidr(first, c); })) ranges.push("Fastly");
        var oc = (N.oracle || []).filter(function (c) { return inCidr(first, c[0]); })[0]; if (oc) ranges.push("Oracle Cloud " + oc[1]);
        if ((N.torguard || []).some(function (c) { return inCidr(first, c); })) ranges.push("Tor entry relay");
        var VPNN = { nord: "NordVPN", mullvad: "Mullvad VPN", proton: "Proton VPN", surfshark: "Surfshark VPN", pia: "Private Internet Access VPN" };
        Object.keys(N.vpn || {}).forEach(function (k) { if ((N.vpn[k] || []).some(function (c) { return inCidr(first, c); })) ranges.push((VPNN[k] || k) + " server"); });
        if (N.tor && !N.tor.length) notes.push("The Tor exit list is empty in the current KRYPTIK data, so Tor was not checked.");
      } else if (!N) failed.push("network ranges (KRYPTIK data)");
      out.ranges = ranges;
      if (isIPv6(target6(p, ips))) notes.push("IPv6 address: blocklists and Tor or cloud range checks are IPv4 only, so only ports and network owner were checked.");
      var cdn = ranges.some(function (x) { return /^Cloudflare/.test(x); });

      if (opts.getLookup && !L) failed.push("threat feeds (KRYPTIK data)");
      var fm = feedMatches(L, p, v4, cdn); out.feeds = fm.hits; out.feedsChecked = !!L;
      fm.sigs.forEach(function (x) { sig(x[0], x[1]); });
      var target = p.ip || first;
      var tasks = [
        target ? internetDb(get, target) : Promise.resolve(undefined),
        target ? ipwho(get, target) : Promise.resolve(undefined),
        first ? dnsbl(get, first) : Promise.resolve(undefined),
        isIPv4(target || "") ? ptr(get, target) : Promise.resolve("")
      ];
      return Promise.all(tasks).then(function (t) {
        var db = t[0], who = t[1], bl = t[2], host = t[3]; out.targetIp = target || ""; out.hostname = host || "";
        if (db === null) failed.push("open ports (Shodan InternetDB)");
        else if (db) {
          out.ports = (db.ports || []).slice().sort(function (a, b) { return a - b; }).map(function (n) { return { port: n, name: PORT_NAMES[n] || "", risky: !!RISKY_PORTS[n] }; });
          out.vulns = db.vulns || []; out.tags = db.tags || [];
          if (db.none) notes.push("Shodan has no scan data for this address. That does not mean nothing is open.");
          var risky = out.ports.filter(function (x) { return x.risky; });
          if (risky.length) sig("medium", "Risky services exposed: " + risky.map(function (x) { return x.port + (x.name ? " " + x.name : ""); }).join(", ") + ".");
          // Shodan CVE matches come from software versions it detected, not from testing. Shown as a fact in Details, never scored.
          var bad = out.tags.filter(function (x) { return /malware|compromised|c2|botnet/i.test(x); });
          if (bad.length) sig("high", "Shodan tags this address: " + bad.join(", ") + ".");
        }
        if (who === null) failed.push("network owner (ipwho.is)");
        else if (who) { var cn = who.connection || {}; out.network = { country: who.country || "", city: [who.city, who.region].filter(Boolean).join(", "), org: cn.org || cn.isp || "", isp: cn.isp || cn.org || "", asn: cn.asn || "", domain: cn.domain || "", usage: usageType(ranges) }; }
        out.anon = anonymizers(ranges, out.tags, out.network);
        if (bl) {
          out.blocklists.checked = bl.length;
          bl.forEach(function (x) { if (x.failed) out.blocklists.failed++; else if (x.refused) out.blocklists.refused++; else if (x.listed) out.blocklists.listed.push(x.name); });
          var n = out.blocklists.listed.length;
          if (n >= 2) sig(isIpTarget ? "high" : "medium", "Listed on " + n + " email blocklists" + (isIpTarget ? "." : " (the IP this name points to; shared hosting can cause this)."));
          else if (n === 1) sig("low", "Listed on 1 email blocklist (" + out.blocklists.listed[0] + ").");
          if (cdn && n) notes.push("The address belongs to Cloudflare, so a listing says little about this site.");
          if (out.blocklists.failed === bl.length) failed.push("blocklists (DNS)");
        }
        if (!isIpTarget) notes.push("Blocklist and port data describe the server this name points to, not the page itself.");
        score(out, cdn);
        return out;
      });
    });
  }

  function score(out, cdn) {
    var w = { critical: 5, high: 3, medium: 2, low: 1 }, s = 0;
    out.signals.forEach(function (x) { s += w[x.sev] || 0; });
    out.score = s; out.risk = Math.min(100, s * 12);
    out.riskLevel = out.risk >= 60 ? "High" : out.risk >= 25 ? "Medium" : "Low";
    // Honest wording: "no signals" is not "safe".
    if (s >= 5) out.verdict = "malicious";
    else if (s >= 3) out.verdict = "suspicious";
    else out.verdict = "clean";
    var strongTor = out.signals.some(function (x) { return /Tor exit/.test(x.text); });
    if (strongTor && out.verdict === "clean") out.verdict = "suspicious";
    out.verdictLabel = out.riskLevel + " risk";
    out.confidenceNote = out.failed.length ? "Some sources did not answer: " + out.failed.join(", ") + ". Treat this verdict as incomplete." : "";
  }

  var API = { certInfo: certInfo, score: score, makeGet: makeGet, isIPv4: isIPv4, check: check, parseInput: parseInput, urlFlags: urlFlags, inCidr: inCidr, registrable: registrable, DNSBL: DNSBL };
  if (typeof module !== "undefined" && module.exports) module.exports = API; else G.KryptikCheck = API;
})(typeof self !== "undefined" ? self : globalThis);
