/* KRYPTIK OSINT: domain exposure report, brand watch, secret finder and a daily watch.
   Everything runs in your browser against free public sources. There is no KRYPTIK server. */
(function () {
  "use strict";
  var G = typeof window !== "undefined" ? window : {}, C = G.Charts || { esc: function (s) { return String(s).replace(/[&<>"']/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; }); } }, esc = C.esc;
  var WKEY = "kryptik_watch";

  /* ---------- helpers ---------- */
  function cleanDomain(s) {
    s = String(s || "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/[\/?#].*$/, "").replace(/:\d+$/, "").replace(/^www\./, "").replace(/\.$/, "");
    return /^([a-z0-9-]{1,63}\.)+[a-z]{2,}$/.test(s) ? s : "";
  }
  function timed(url, ms, opts) {
    var ctl = new AbortController(), t = setTimeout(function () { ctl.abort(); }, ms || 15000), o = { signal: ctl.signal };
    if (opts) Object.keys(opts).forEach(function (k) { o[k] = opts[k]; });
    return fetch(url, o).then(function (r) { clearTimeout(t); return r; }, function (e) { clearTimeout(t); throw e; });
  }
  function dns(name, type) {
    return timed("https://dns.google/resolve?name=" + encodeURIComponent(name) + "&type=" + type, 9000).then(function (r) { return r.json(); }).then(function (j) { return (j.Answer || []).filter(function (a) { return a.type === ({ A: 1, AAAA: 28, MX: 15, NS: 2, TXT: 16, CAA: 257 })[type]; }).map(function (a) { return String(a.data).replace(/^"|"$/g, "").replace(/" "/g, ""); }); }).catch(function () { return null; });
  }
  var HIBP = null;
  var HIBPT = 0;
  // Asked again when the last answer is older than two minutes, so reopening the tool shows breaches added since.
  function breaches() { if (HIBP && Date.now() - HIBPT < 120000) return HIBP; HIBPT = Date.now(); return (HIBP = timed("https://haveibeenpwned.com/api/v3/breaches", 20000).then(function (r) { return r.json(); }).catch(function () { HIBPT = 0; return null; })); }
  function breachesFor(list, d) { return (list || []).filter(function (b) { var bd = (b.Domain || "").toLowerCase(); return bd && (bd === d || d.endsWith("." + bd) || bd.endsWith("." + d)); }); }
  /* certificate rows: crt.sh first, Certspotter as the backup. Both are free and need no key. */
  function certrows(d) {
    return timed("https://crt.sh/?q=%25." + encodeURIComponent(d) + "&output=json", 22000).then(function (r) { if (!r.ok) throw 0; return r.json(); }).catch(function () {
      return timed("https://api.certspotter.com/v1/issuances?domain=" + encodeURIComponent(d) + "&include_subdomains=true&expand=dns_names&expand=issuer", 22000).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) {
        return j.map(function (c) { return { name_value: (c.dns_names || []).join("\n"), not_before: c.not_before, not_after: c.not_after, issuer_name: "O=" + ((c.issuer && (c.issuer.friendly_name || c.issuer.name)) || "").replace(/,/g, " "), serial_number: c.cert_sha256 || c.id }; });
      });
    });
  }
  function subdomains(d) {
    return certrows(d).then(function (j) {
      var s = {}; j.forEach(function (c) { String(c.name_value).split("\n").forEach(function (n) { n = n.trim().toLowerCase(); if (n && n.indexOf("*") < 0 && (n === d || n.endsWith("." + d))) s[n] = 1; }); });
      return Object.keys(s).sort();
    }).catch(function () { return null; });
  }
  function rdap(d) {
    return timed("https://rdap.org/domain/" + encodeURIComponent(d), 15000).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) {
      var ev = {}; (j.events || []).forEach(function (e) { ev[e.eventAction] = e.eventDate; });
      var reg = ""; (j.entities || []).forEach(function (e) { if ((e.roles || []).indexOf("registrar") >= 0 && e.vcardArray) (e.vcardArray[1] || []).forEach(function (v) { if (v[0] === "fn") reg = v[3]; }); });
      return { created: ev.registration, expires: ev.expiration, registrar: reg };
    }).catch(function () { return null; });
  }
  function ports(ip) { return timed("https://internetdb.shodan.io/" + ip, 9000).then(function (r) { return r.status === 404 ? { ports: [], vulns: [] } : r.json(); }).catch(function () { return null; }); }
  function daysTo(iso) { return iso ? (Date.parse(iso) - Date.now()) / 864e5 : null; }
  function pool(items, n, fn) {
    var i = 0, out = new Array(items.length);
    return new Promise(function (res) {
      var running = 0, done = 0;
      if (!items.length) return res(out);
      function next() { while (running < n && i < items.length) { (function (k) { running++; fn(items[k]).then(function (v) { out[k] = v; }, function () { out[k] = null; }).then(function () { running--; done++; if (done === items.length) res(out); else next(); }); })(i++); } }
      next();
    });
  }

  /* ---------- lookalike generator (pure) ---------- */
  var HOMO = { o: ["0"], l: ["1", "i"], i: ["l", "1"], a: ["4"], e: ["3"], s: ["5"], m: ["rn"], w: ["vv"], d: ["cl"] };
  var TLDS = ["com", "net", "org", "co", "io", "app", "online", "xyz", "support", "info", "biz"];
  var AFFIX = ["login", "secure", "support", "portal", "verify", "account", "help", "mail"];
  function lookalikes(domain, cap) {
    var p = domain.split("."), label = p[0], tld = p.slice(1).join("."), set = {}, out = [];
    function add(l, t) { var d = l + "." + (t || tld); if (l && /^[a-z0-9-]+$/.test(l) && l[0] !== "-" && l[l.length - 1] !== "-" && d !== domain && !set[d]) { set[d] = 1; out.push(d); } }
    for (var i = 0; i < label.length; i++) {
      add(label.slice(0, i) + label.slice(i + 1));
      add(label.slice(0, i) + label[i] + label.slice(i));
      if (i < label.length - 1) add(label.slice(0, i) + label[i + 1] + label[i] + label.slice(i + 2));
      (HOMO[label[i]] || []).forEach(function (h) { add(label.slice(0, i) + h + label.slice(i + 1)); });
      if (i > 0) add(label.slice(0, i) + "-" + label.slice(i));
    }
    TLDS.forEach(function (t) { if (t !== tld) add(label, t); });
    AFFIX.forEach(function (a) { add(label + "-" + a); add(a + "-" + label); add(label + a); });
    return out.slice(0, cap || 160);
  }

  /* ---------- secret finder (pure) ---------- */
  var RULES = [
    ["AWS access key ID", /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, "Deactivate it in IAM and create a new one. Check CloudTrail for use of this key."],
    ["GitHub token", /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, "Revoke it in GitHub settings, then check the audit log."],
    ["GitHub fine-grained token", /\bgithub_pat_[A-Za-z0-9_]{50,}\b/g, "Revoke it in GitHub settings."],
    ["Google API key", /\bAIza[0-9A-Za-z_\-]{35}\b/g, "Delete or restrict the key in Google Cloud and create a new one."],
    ["Slack token", /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, "Revoke it in the Slack admin page."],
    ["Stripe live key", /\b[sr]k_live_[0-9a-zA-Z]{20,}\b/g, "Roll the key in the Stripe dashboard right away."],
    ["Anthropic API key", /\bsk-ant-[A-Za-z0-9_\-]{20,}\b/g, "Delete the key in the Anthropic console and create a new one."],
    ["OpenAI API key", /\bsk-(proj-)?[A-Za-z0-9_\-]{32,}\b/g, "Delete the key in the OpenAI dashboard and create a new one."],
    ["SendGrid key", /\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b/g, "Delete the key in SendGrid and create a new one."],
    ["npm token", /\bnpm_[A-Za-z0-9]{36}\b/g, "Revoke the token on npmjs.com."],
    ["Private key block", /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/g, "Treat the key as stolen. Generate a new pair and replace the old public key everywhere."],
    ["JSON Web Token", /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "Expire the session or rotate the signing secret if it is a live token."],
    ["Discord webhook", /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_\-]+/g, "Delete the webhook and create a new one."],
    ["Slack webhook", /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9]+\/B[A-Za-z0-9]+\/[A-Za-z0-9]+/g, "Revoke the webhook in Slack."],
    ["Telegram bot token", /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g, "Revoke it with BotFather."],
    ["Azure storage key", /AccountKey=[A-Za-z0-9+\/=]{40,}/g, "Regenerate the storage account key."],
    ["Password in text", /\b(?:password|passwd|pwd|secret)\s*[:=]\s*["']?([^\s"'`;,]{6,})/gi, "Change the password and move it to a secrets manager."]
  ];
  function mask(v) { v = String(v); return v.length <= 8 ? "****" : v.slice(0, 4) + "…" + "*".repeat(6) + v.slice(-2); }
  function scan(text) {
    var found = [], lines = String(text).split("\n");
    lines.forEach(function (ln, idx) {
      RULES.forEach(function (r) { r[1].lastIndex = 0; var m; while ((m = r[1].exec(ln))) { found.push({ type: r[0], line: idx + 1, value: m[0], shown: mask(m[1] && r[0] === "Password in text" ? m[1] : m[0]), fix: r[2] }); if (m.index === r[1].lastIndex) r[1].lastIndex++; } });
    });
    return found;
  }
  function redact(text, found) { var t = String(text); found.map(function (f) { return f.value; }).sort(function (a, b) { return b.length - a.length; }).forEach(function (v) { t = t.split(v).join("[REDACTED]"); }); return t; }

  /* ---------- exposure report ---------- */
  var RISKY = { 21: "FTP", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "SQL Server", 3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB", 2375: "Docker API" };
  function grade(s) { return s >= 90 ? "A" : s >= 80 ? "B" : s >= 65 ? "C" : s >= 50 ? "D" : "F"; }
  function report(d, el, onDone) {
    var F = [], score = 100;
    function find(sev, title, fix, pts) { F.push({ sev: sev, title: title, fix: fix }); score -= pts || 0; }
    el.innerHTML = '<div class="card"><p class="muted">Checking ' + esc(d) + '. DNS, mail protection, certificates, registration, open ports and breach history. This takes about 20 seconds.</p></div>';
    var sel = ["google", "selector1", "selector2", "default", "k1", "s1", "mail", "dkim"];
    return Promise.all([dns(d, "A"), dns(d, "AAAA"), dns(d, "MX"), dns(d, "NS"), dns(d, "TXT"), dns(d, "CAA"), dns("_dmarc." + d, "TXT"), Promise.all(sel.map(function (s) { return dns(s + "._domainkey." + d, "TXT"); })), subdomains(d), rdap(d), breaches()]).then(function (r) {
      var A = r[0] || [], MX = r[2] || [], NS = r[3] || [], TXT = r[4] || [], CAA = r[5] || [], DM = (r[6] || []).filter(function (t) { return /^v=DMARC1/i.test(t); })[0], DK = sel.filter(function (s, i) { return (r[7][i] || []).some(function (t) { return /p=[A-Za-z0-9+\/=]{20,}/.test(t); }); }), SUBS = r[8], RD = r[9], BR = breachesFor(r[10], d);
      var SPF = TXT.filter(function (t) { return /^v=spf1/i.test(t); })[0];
      if (!A.length && !MX.length) find("high", "The domain does not resolve", "Check the name is spelled right and still registered.", 0);
      if (MX.length) {
        if (!SPF) find("high", "No SPF record", "Publish a TXT record such as v=spf1 include:your-mail-provider -all so others cannot send as you.", 15);
        else if (/\+all/.test(SPF)) find("high", "SPF allows anyone (+all)", "Change +all to -all or ~all and list your real senders.", 15);
        else if (/\?all/.test(SPF)) find("medium", "SPF does not enforce (?all)", "Use -all or ~all.", 6);
        else if (/~all/.test(SPF)) find("low", "SPF uses soft fail (~all)", "Move to -all once your senders are all listed.", 2);
        if (!DM) find("high", "No DMARC record", "Add a TXT record at _dmarc with v=DMARC1; p=quarantine; rua=mailto:you@yourdomain, then move to p=reject.", 20);
        else if (/p=none/i.test(DM)) find("medium", "DMARC only monitors (p=none)", "Review the reports, then move to p=quarantine and p=reject.", 10);
        else if (/p=quarantine/i.test(DM)) find("low", "DMARC quarantines but does not reject", "Move to p=reject when reports look clean.", 3);
        if (!DK.length) find("low", "No common DKIM selector found", "This only checks eight common names. Confirm DKIM is on with your mail provider.", 0);
      } else find("info", "No mail servers (MX)", "Fine if the domain sends no email. If so, publish v=spf1 -all and DMARC p=reject to stop spoofing.", 0);
      if (!CAA.length) find("low", "No CAA record", "Add a CAA record to limit which certificate authorities can issue for the domain.", 3);
      if (RD) {
        var left = daysTo(RD.expires), age = -daysTo(RD.created);
        if (left != null && left < 30) find("high", "Domain expires in " + Math.max(0, Math.round(left)) + " days", "Renew it now and turn on auto renew. Expired domains get taken over.", 10);
        else if (left != null && left < 90) find("medium", "Domain expires in " + Math.round(left) + " days", "Renew it and turn on auto renew.", 3);
        if (age != null && age < 90) find("info", "Domain is only " + Math.round(age) + " days old", "New domains deserve extra caution from visitors.", 0);
      }
      if (BR.length) find("high", BR.length + " known breach" + (BR.length > 1 ? "es" : "") + " involving this domain", "Make sure affected users reset passwords and have multi-factor on. Details are below.", Math.min(15, BR.length * 5));
      if (!A.length && !MX.length && !NS.length) { el.innerHTML = '<div class="card"><p><span class="sev high">does not exist</span> ' + esc(d) + " has no DNS records. Check the spelling, or it may not be registered.</p></div>"; return null; }
      var res = { d: d, A: A, MX: MX, NS: NS, SPF: SPF, DM: DM, SUBS: SUBS, RD: RD, BR: BR, F: F, ips: A.slice(0, 3) };
      return Promise.all(res.ips.map(ports)).then(function (pp) {
        res.pp = pp;
        pp.forEach(function (p, i) { if (!p) return; (p.ports || []).forEach(function (n) { if (RISKY[n]) find("high", RISKY[n] + " (port " + n + ") is open to the internet on " + res.ips[i], "Close it at the firewall or put it behind a VPN.", 10); });
          if ((p.vulns || []).length) find("high", p.vulns.length + " known vulnerabilit" + (p.vulns.length > 1 ? "ies" : "y") + " listed for " + res.ips[i], "Patch or update the software behind that address. See " + p.vulns.slice(0, 3).join(", ") + ".", 10); });
        res.score = Math.max(0, Math.min(100, score)); res.grade = grade(res.score); return res;
      });
    }).then(function (res) { if (!res) return null; draw(res, el); if (onDone) onDone(res); return res; });
  }
  var SEVC = { high: "critical", medium: "medium", low: "low", info: "low" };
  function draw(r, el) {
    var order = { high: 0, medium: 1, low: 2, info: 3 }, F = r.F.slice().sort(function (a, b) { return order[a.sev] - order[b.sev]; });
    var pb = (r.pp || []).map(function (p, i) { return '<div class="rule"><b class="mono">' + esc(r.ips[i]) + '</b><span class="muted">' + (p ? ((p.ports || []).length ? esc((p.ports || []).join(", ")) : "no open ports on record") : "not available") + "</span></div>"; }).join("");
    el.innerHTML = '<div class="card" id="rep"><div class="det"><div class="big' + (r.score < 65 ? " bad" : "") + '">' + r.grade + '<small> ' + r.score + ' / 100</small></div><div style="flex:1;min-width:240px"><b style="font-size:20px">' + esc(r.d) + '</b><div class="muted" style="margin-top:6px">Exposure grade from public checks only. It does not replace a penetration test.</div></div><button class="btn" data-os="print" type="button">Print or save as PDF</button><button class="btn pri" data-os="watch" data-d="' + esc(r.d) + '" type="button">Watch this domain</button></div></div>' +
      '<div class="card mt"><header><h2>Findings</h2><span class="muted">' + F.length + "</span></header>" + (F.length ? F.map(function (f) { return '<div class="rule"><b>' + esc(f.title) + '</b><span class="sev ' + SEVC[f.sev] + '">' + f.sev + '</span><span class="muted" style="flex:1 1 100%;order:3;font-weight:400">' + esc(f.fix) + "</span></div>"; }).join("") : '<div class="empty">Nothing found.</div>') + "</div>" +
      '<div class="grid g2 mt"><div class="card"><header><h2>Mail and DNS</h2></header><div class="rule"><b>Mail servers</b><span class="muted">' + esc((r.MX.join(", ") || "none").slice(0, 160)) + '</span></div><div class="rule"><b>SPF</b><span class="muted" style="word-break:break-all">' + esc(r.SPF || "missing") + '</span></div><div class="rule"><b>DMARC</b><span class="muted" style="word-break:break-all">' + esc(r.DM || "missing") + '</span></div><div class="rule"><b>Name servers</b><span class="muted">' + esc(r.NS.join(", ") || "unknown") + '</span></div></div>' +
      '<div class="card"><header><h2>Registration</h2></header>' + (r.RD ? '<div class="rule"><b>Registrar</b><span class="muted">' + esc(r.RD.registrar || "unknown") + '</span></div><div class="rule"><b>Created</b><span class="muted">' + esc((r.RD.created || "").slice(0, 10)) + '</span></div><div class="rule"><b>Expires</b><span class="muted">' + esc((r.RD.expires || "").slice(0, 10)) + "</span></div>" : '<p class="muted">Registration data was not available for this domain ending.</p>') + "</div></div>" +
      '<div class="grid g2 mt"><div class="card"><header><h2>Open ports</h2><span class="muted">Shodan InternetDB</span></header>' + (pb || '<p class="muted">No addresses to check.</p>') + '</div><div class="card"><header><h2>Breach history</h2><span class="muted">Have I Been Pwned catalogue</span></header>' + (r.BR.length ? r.BR.map(function (b) { return '<div class="rule"><b>' + esc(b.Title) + '</b><span class="muted">' + esc((b.BreachDate || "").slice(0, 7)) + ", " + Number(b.PwnCount).toLocaleString() + ' accounts</span><span class="muted" style="flex:1 1 100%;order:3;font-weight:400">' + esc((b.DataClasses || []).join(", ")) + "</span></div>"; }).join("") : '<p class="muted">This domain is not named in any breach HIBP has catalogued. Breaches of other services can still expose your users.</p>') + "</div></div>" +
      '<div class="card mt"><header><h2>Subdomains from certificates</h2><span class="muted">' + (r.SUBS ? r.SUBS.length + " found" : "not available") + '</span></header>' + (r.SUBS && r.SUBS.length ? '<div class="tags">' + r.SUBS.slice(0, 80).map(function (s) { return '<a class="pill" href="#/lookup/' + esc(s) + '">' + esc(s) + "</a>"; }).join("") + "</div>" : '<p class="muted">' + (r.SUBS ? "None on public certificates." : "The certificate search did not answer. Try again in a minute.") + "</p>") + "</div>";
  }

  /* ---------- brand watch ---------- */
  function brand(d, el, onDone) {
    var cand = lookalikes(d, 160), found = [];
    el.innerHTML = '<div class="card"><p class="muted" id="bw-p">Checking ' + cand.length + " look alike names for " + esc(d) + "…</p></div>";
    return pool(cand, 10, function (c) { return dns(c, "A").then(function (a) { return a && a.length ? dns(c, "MX").then(function (m) { return { d: c, ip: a[0], mx: !!(m && m.length) }; }) : null; }); }).then(function (res) {
      found = res.filter(Boolean).sort(function (a, b) { return (b.mx - a.mx) || a.d.localeCompare(b.d); });
      el.innerHTML = '<div class="card"><header><h2>' + found.length + " look alike domain" + (found.length === 1 ? "" : "s") + " registered</h2><span class=\"muted\">" + cand.length + " names checked</span></header>" +
        (found.length ? found.map(function (f) { return '<div class="rule"><b class="mono">' + esc(f.d) + '</b>' + (f.mx ? '<span class="sev high">can send mail</span>' : "") + '<span class="muted">' + esc(f.ip) + '</span><span style="order:5;display:flex;gap:8px"><a class="btn" target="_blank" rel="noopener noreferrer" href="https://urlscan.io/domain/' + esc(f.d) + '">urlscan</a><a class="btn" target="_blank" rel="noopener noreferrer" href="https://www.virustotal.com/gui/domain/' + esc(f.d) + '">VirusTotal</a><a class="btn" href="#/lookup/' + esc(f.d) + '">Look up</a></span></div>'; }).join("") : '<div class="empty">None of the names checked are registered.</div>') +
        '<p class="muted" style="margin-top:10px">Registered does not mean malicious. Many are parked or owned by the brand. Look-alikes that can send mail deserve a closer look first. It tests common typos, look alike characters, other endings and words such as login and support.</p></div>';
      if (onDone) onDone(found); return found;
    });
  }

  /* ---------- daily watch (saved in this browser) ---------- */
  function wload() { try { return JSON.parse(localStorage.getItem(WKEY) || "null") || { d: [], ev: [], seen: 0 }; } catch (e) { return { d: [], ev: [], seen: 0 }; } }
  function wsave(w) { try { localStorage.setItem(WKEY, JSON.stringify(w)); } catch (e) { } }
  function checkOne(item) {
    return Promise.all([breaches(), subdomains(item.d), pool(lookalikes(item.d, 60), 8, function (c) { return dns(c, "A").then(function (a) { return a && a.length ? c : null; }); })]).then(function (r) {
      var ev = [], now = new Date().toISOString().slice(0, 10), b = breachesFor(r[0], item.d).map(function (x) { return x.Name; }), subs = r[1], look = (r[2] || []).filter(Boolean);
      if (item.base) {
        b.filter(function (n) { return item.b.indexOf(n) < 0; }).forEach(function (n) { ev.push({ t: now, d: item.d, m: "New breach in the catalogue naming this domain: " + n }); });
        if (subs && item.s) { var ns = subs.filter(function (s) { return item.s.indexOf(s) < 0; }); if (ns.length) ev.push({ t: now, d: item.d, m: ns.length + " new subdomain" + (ns.length > 1 ? "s" : "") + " on public certificates: " + ns.slice(0, 5).join(", ") }); }
        look.filter(function (l) { return item.l.indexOf(l) < 0; }).forEach(function (l) { ev.push({ t: now, d: item.d, m: "New look alike domain registered: " + l }); });
      }
      item.b = b; if (subs) item.s = subs; item.l = look; item.base = true; item.at = Date.now(); return ev;
    });
  }
  function tick(force) {
    var w = wload(), due = w.d.filter(function (i) { return force || !i.at || Date.now() - i.at > 6 * 36e5; });
    if (!due.length) return Promise.resolve(0);
    return due.reduce(function (p, it) { return p.then(function (n) { return checkOne(it).then(function (ev) { w.ev = ev.concat(w.ev).slice(0, 100); return n + ev.length; }); }); }, Promise.resolve(0)).then(function (n) { wsave(w); badge(); if (n > 0 && !force && G.Settings) Settings.notify("KRYPTIK daily watch", n + (n === 1 ? " new finding" : " new findings") + " for the domains you watch. Open OSINT, Daily watch.", true); return n; });
  }
  function notifRow() {
    if (!G.Notification) return '';
    var on = G.Settings && Settings.prefs().desktop && Notification.permission === "granted";
    return '<div style="display:flex;gap:10px;align-items:center;margin:0 0 12px">' + (on ? '<span class="sev low">notifications on</span><span class="muted">Change this in Settings.</span>' : (Notification.permission === "denied" ? '<span class="muted">Notifications are blocked for this site in your browser settings.</span>' : '<button class="btn" data-os="notify" type="button">Turn on notifications</button>')) + '</div>';
  }
  function badge() { var w = wload(), n = Math.max(0, w.ev.length - (w.seen || 0)), a = document.querySelector('#nav a[data-r="osint"]'); if (!a) return; var b = a.querySelector(".bdg"); if (n) { if (!b) { b = document.createElement("span"); b.className = "bdg"; a.appendChild(b); } b.textContent = n; } else if (b) b.remove(); }
  function watchCard() {
    var w = wload();
    return '<div class="card"><header><h2>Daily watch</h2><span class="muted">saved in this browser</span></header><form id="wf" class="sub"><label class="sr" for="wd">Domain</label><input id="wd" placeholder="yourcompany.com" required><button class="btn pri" type="submit">Watch domain</button></form>' +
      '<p class="muted" style="margin:0 0 10px">Add a domain and KRYPTIK rechecks it each time you open the site, at most every 6 hours, for new breaches naming it, new subdomains and new look alike domains. What it finds shows here and as a number on the OSINT menu. The list lives only in this browser on this device. KRYPTIK has no accounts and no server, so it cannot send email or alerts when the site is closed. If you turn on notifications, your browser shows a pop up when a check finds something, as long as KRYPTIK is open in a tab.</p>' + notifRow() +
      (w.d.length ? w.d.map(function (i) { return '<div class="rule"><b class="mono">' + esc(i.d) + '</b><span class="muted">' + (i.at ? "checked " + Math.max(1, Math.round((Date.now() - i.at) / 6e4)) + " min ago" : "waiting for first check") + '</span><span style="order:5;display:flex;gap:8px"><a class="btn" href="#/osint/report/' + esc(i.d) + '">Report</a><button class="btn" data-os="unwatch" data-d="' + esc(i.d) + '" type="button">Stop</button></span></div>'; }).join("") : '<p class="muted">No domains yet.</p>') +
      '<div style="display:flex;gap:10px;margin:12px 0"><button class="btn" data-os="check" type="button">Check now</button><button class="btn" data-os="read" type="button">Mark alerts as read</button></div><h3 style="margin:14px 0 6px">Alerts</h3>' +
      (w.ev.length ? w.ev.slice(0, 30).map(function (e, i) { return '<div class="rule"><b>' + esc(e.m) + '</b><span class="muted">' + esc(e.d) + ", " + esc(e.t) + (i < w.ev.length - (w.seen || 0) ? ' <span class="sev critical">new</span>' : "") + "</span></div>"; }).join("") : '<p class="muted">Nothing changed yet. The first check sets the baseline.</p>') + "</div>";
  }

  /* ---------- page ---------- */
  var TOOLS = [
    ["asn", "ASN and network", "network"], ["locate", "IP location", "network"], ["dnsbl", "Blocklist check", "network"], ["netcheck", "Tor, VPN and cloud check", "network"], ["rdns", "Reverse DNS", "network"], ["cidr", "CIDR calculator", "network"],
    ["report", "Exposure report", "domains"], ["subs", "Subdomains", "domains"], ["certs", "Certificates", "domains"], ["rdap", "Registration", "domains"], ["dnsq", "DNS lookup", "domains"], ["dnssec", "DNS health", "domains"], ["dangling", "Dangling DNS", "domains"], ["mailsec", "Email security", "domains"],
    ["person", "Find a person by name", "people"], ["email", "Email checker", "people"], ["headers", "Email headers", "people"], ["username", "Username search", "people"],
    ["extract", "IOC extractor", "files"], ["decode", "Decoder", "files"], ["payload", "Payload checker", "files"], ["urlx", "URL analyzer", "files"], ["hash", "File and text hash", "files"], ["defang", "Defang and refang", "files"], ["secrets", "Secret finder", "files"], ["exif", "Photo metadata", "files"],
    ["breaches", "Breach explorer", "breach"], ["pwd", "Password check", "breach"],
    ["company", "Find a company", "brand"], ["brand", "Brand watch", "brand"], ["watch", "Daily watch", "brand"],
    ["cve", "CVE lookup", "research"], ["pkg", "Package check", "research"], ["wayback", "Website history", "research"],
    ["dorks", "Search dork builder", "search"]
  ];
  var OLD = ["report", "brand", "secrets", "watch"];
  function groupOf(t) { var m = TOOLS.filter(function (x) { return x[0] === t; })[0]; return m ? m[2] : "domains"; }
  /* The first screen of the toolkit: pick what you want to find out, not a tool name. */
  var START = [
    ["Find a person", "Start with what you know: a name, a username, an email address or a phone number.", [["person", "Find a person by name", "One form for a name, username, email, phone and place, with filters by platform"], ["username", "Username search", "Is this handle used on other sites? Real answers on 8 sites, links to hundreds more"], ["email", "Email checker", "Does the address have a public profile, plus a link to check whether it has leaked"]]],
    ["Check a website or company", "See what a domain shows to the world and where it is weak.", [["company", "Find a company or brand", "Search links and quick checks from a name or a website"], ["report", "Exposure report", "One page that grades a domain from public checks"], ["subs", "Subdomains", "The hidden addresses a company runs"], ["certs", "Certificates", "Every security certificate ever issued for it"], ["rdap", "Registration", "Who registered it and when"], ["mailsec", "Email security", "Can someone send mail pretending to be this domain"], ["dnssec", "DNS health", "Are the basic DNS protections in place"], ["dnsq", "DNS lookup", "Read any DNS record of a domain"], ["dangling", "Dangling DNS", "Find old records that could be taken over"], ["wayback", "Website history", "What a site looked like in the past"]]],
    ["Check an IP address", "Who owns it, where it is, and whether it is on a blocklist.", [["locate", "IP location", "Which city it is registered to, shown on a map"], ["asn", "ASN and network", "The owner and the network it belongs to"], ["netcheck", "Tor, VPN and cloud check", "Is it a Tor exit, a VPN or a cloud server"], ["dnsbl", "Blocklist check", "Is it on spam blocklists"], ["rdns", "Reverse DNS", "The name it announces"], ["cidr", "CIDR calculator", "Work out the range of a network block"]]],
    ["Check a link, file or text", "Paste something suspicious and see what is inside.", [["urlx", "URL analyzer", "Take a link apart without visiting it"], ["payload", "Payload checker", "Unpack encoded scripts and flag known malicious patterns"], ["hash", "File and text hash", "Get the SHA fingerprint of a file or text"], ["extract", "IOC extractor", "Pull addresses, links and hashes out of a report"], ["secrets", "Secret finder", "Find passwords and keys left in text"], ["decode", "Decoder", "Base64, URL, hex and more"], ["headers", "Email headers", "Read where a suspicious email really came from"], ["defang", "Defang and refang", "Make a link safe to share, or clickable again"], ["exif", "Photo metadata", "See the hidden details inside a photo, such as where it was taken"]]],
    ["Check a leak or password", "Has something been exposed in a breach?", [["breaches", "Breach explorer", "Search known breaches by company"], ["pwd", "Password check", "Has this password leaked, without sending it anywhere"], ["email", "Email checker", "Which breaches include this address"]]],
    ["Look up a weakness", "Find out how serious a vulnerability is and whether it is being used.", [["cve", "CVE lookup", "Severity, exploit chance and whether CISA says it is exploited"], ["pkg", "Package check", "Known security problems in a software package version"]]],
    ["Watch your own brand", "Keep an eye on a domain you own.", [["brand", "Brand watch", "Look alike domains that could be used against you"], ["watch", "Daily watch", "Rechecks your domains every time you open KRYPTIK"], ["dorks", "Search dork builder", "Searches that find your own exposed files"]]]
  ];
  function startPage(ctx) {
    ctx.view.innerHTML = '<div class="ph"><h1>OSINT</h1><p>Pick what you want to find out. Every tool runs in your browser and uses free public sources. Tools that ask another website say so before you press the button.</p></div>' +
      '<div class="grid g2 osint-start">' + START.map(function (b) { return '<div class="card"><header><h2>' + esc(b[0]) + '</h2></header><p class="muted" style="margin:0 0 10px">' + esc(b[1]) + "</p>" + b[2].map(function (t) { return '<div class="rule"><a href="#/osint/' + t[0] + '"><b>' + esc(t[1]) + '</b></a><span class="muted">' + esc(t[2]) + "</span></div>"; }).join("") + "</div>"; }).join("") + "</div>";
  }
  function render(arg, ctx) {
    if (!String(arg || "").trim()) return startPage(ctx);
    var parts = String(arg || "").split("/"), tab = TOOLS.some(function (x) { return x[0] === parts[0]; }) ? parts[0] : "report", pre = parts.slice(1).join("/");
    var TABS = TOOLS.filter(function (x) { return x[2] === groupOf(tab); });
    ctx.view.innerHTML = '<div class="ph"><h1>OSINT</h1><p>Look up a person, a website, an IP address, a link, a file or a leak using free public sources. Everything runs in your browser.</p></div>' +
      '<div class="tags" style="margin-bottom:14px"><a class="pill" href="#/osint">All tasks</a>' + TABS.map(function (t) { return '<a class="pill' + (t[0] === tab ? " on" : "") + '" href="#/osint/' + t[0] + '">' + t[1] + "</a>"; }).join("") + '</div><div id="os-body"></div><div id="os-out" class="mt"></div>';
    var body = document.getElementById("os-body"), out = document.getElementById("os-out");
    function form(label, btn, note) { body.innerHTML = '<div class="card"><form id="osf" class="sub"><label class="sr" for="osd">' + label + '</label><input id="osd" placeholder="' + label + '" value="' + esc(pre) + '" required><button class="btn pri" type="submit">' + btn + '</button></form><p class="muted">' + note + "</p></div>"; }
    var last = null, isNew = OLD.indexOf(tab) < 0;
    if (isNew) { if (G.Osint2) G.Osint2.run(tab, pre, body, out, ctx); }
    else if (tab === "report") { form("yourcompany.com", "Run report", "Only look at domains you own or have permission to assess. It uses public DNS, certificate logs, registration data, Shodan InternetDB and the Have I Been Pwned breach catalogue. The domain name is sent to those services."); }
    else if (tab === "brand") { form("yourcompany.com", "Find look alikes", "Enter your own brand domain. The generated names are sent to Google's public DNS to see which are registered."); }
    else if (tab === "secrets") {
      body.innerHTML = '<div class="card"><label class="sr" for="oss">Text to scan</label><textarea id="oss" rows="9" style="width:100%" placeholder="Paste code, a config file, a log or a message"></textarea><div style="display:flex;gap:10px;margin-top:10px"><button class="btn pri" data-os="scan" type="button">Scan for secrets</button><button class="btn" data-os="redact" type="button">Copy redacted version</button></div><p class="muted" style="margin-top:8px">Nothing you paste leaves your browser. It looks for cloud keys, tokens, private keys, webhooks and passwords in text. It cannot prove a key is live or catch every format.</p></div>';
    } else { body.innerHTML = watchCard(); }
    var f = document.getElementById("osf");
    if (f) f.onsubmit = function (e) {
      e.preventDefault(); var d = cleanDomain(document.getElementById("osd").value);
      if (!d) { out.innerHTML = '<div class="card"><div class="empty">Enter a domain like example.com.</div></div>'; return; }
      location.hash = "#/osint/" + tab + "/" + d; };
    if (pre && (tab === "report" || tab === "brand")) { var d0 = cleanDomain(pre); if (d0) (tab === "report" ? report(d0, out, function (r) { last = r; }) : brand(d0, out)); else out.innerHTML = '<div class="card"><div class="empty">Enter a domain like example.com.</div></div>'; }
    if (tab === "watch") { var wf = document.getElementById("wf"); wf.onsubmit = function (e) { e.preventDefault(); var d = cleanDomain(document.getElementById("wd").value), w = wload(); if (!d) return; if (!w.d.some(function (i) { return i.d === d; })) w.d.push({ d: d, b: [], s: null, l: [], base: false }); wsave(w); tick(true).then(function () { body.innerHTML = watchCard(); body.querySelector("#wf").onsubmit = wf.onsubmit; }); body.innerHTML = '<div class="card"><p class="muted">Checking ' + esc(d) + "…</p></div>"; }; }
    ctx.view.onclick = function (e) {
      var b = e.target.closest("[data-os]"); if (!b) return; var a = b.getAttribute("data-os"), d = b.getAttribute("data-d");
      if (a === "print") window.print();
      else if (a === "watch") { var w = wload(); if (!w.d.some(function (i) { return i.d === d; })) { w.d.push({ d: d, b: [], s: null, l: [], base: false }); wsave(w); } location.hash = "#/osint/watch"; }
      else if (a === "unwatch") { var w2 = wload(); w2.d = w2.d.filter(function (i) { return i.d !== d; }); wsave(w2); body.innerHTML = watchCard(); }
      else if (a === "check") { b.textContent = "Checking…"; tick(true).then(function () { render("watch", ctx); }); }
      else if (a === "notify") { if (G.Settings) Settings.enableDesktop(function () { render("watch", ctx); }); }
      else if (a === "read") { var w3 = wload(); w3.seen = w3.ev.length; wsave(w3); badge(); render("watch", ctx); }
      else if (a === "scan" || a === "redact") {
        var txt = document.getElementById("oss").value, fnd = scan(txt);
        if (a === "redact") { var rd = redact(txt, fnd); (navigator.clipboard && navigator.clipboard.writeText ? navigator.clipboard.writeText(rd) : Promise.reject()).then(function () { b.textContent = "Copied"; }, function () { prompt("Copy the redacted text", rd); }); return; }
        out.innerHTML = '<div class="card"><header><h2>' + (fnd.length ? fnd.length + " possible secret" + (fnd.length > 1 ? "s" : "") + " found" : "Nothing found") + "</h2></header>" + (fnd.length ? fnd.map(function (x) { return '<div class="rule"><b>' + esc(x.type) + '</b><span class="muted">line ' + x.line + '</span><span class="mono" style="order:3;flex:1 1 100%">' + esc(x.shown) + '</span><span class="muted" style="order:4;flex:1 1 100%;font-weight:400">' + esc(x.fix) + "</span></div>"; }).join("") + '<p class="muted" style="margin-top:8px">If a real secret was shared anywhere, treat it as exposed and rotate it, even after deleting the text.</p>' : '<div class="empty">No known secret patterns in that text. That is not proof it is clean.</div>') + "</div>";
      }
    };
    if (tab === "watch") { var w4 = wload(); w4.seen = w4.ev.length; wsave(w4); setTimeout(badge, 0); }
  }
  G.Osint = { tools: TOOLS, groupNames: { domains: "domains", network: "IP and network", brand: "brand and watch", people: "people and email", breach: "breaches", files: "files and text", research: "research", search: "search helpers" }, groupOf: groupOf, h: { dns: dns, timed: timed, certrows: certrows, subdomains: subdomains, rdap: rdap, breaches: breaches, pool: pool, cleanDomain: cleanDomain, ports: ports }, render: render, watchTick: function () { badge(); return tick(false); }, lookalikes: lookalikes, scan: scan, redact: redact, cleanDomain: cleanDomain, grade: grade };
  if (typeof module !== "undefined") module.exports = G.Osint;
})();
