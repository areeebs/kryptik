/* KRYPTIK OSINT tools, part two. Free public sources and local-only utilities. No KRYPTIK server. */
(function () {
  "use strict";
  var G = window, esc = G.Charts.esc, H = null;
  function h() { return H || (H = G.Osint.h); }
  function fld(id, label, ph, btn, note) { return '<div class="card"><form data-f class="sub"><label class="sr" for="' + id + '">' + label + '</label><input id="' + id + '" placeholder="' + ph + '" autocomplete="off" required><button class="btn pri" type="submit">' + btn + "</button></form>" + (note ? '<p class="muted">' + note + "</p>" : "") + "</div>"; }
  function area(id, label, ph, btns, note) { return '<div class="card"><label class="sr" for="' + id + '">' + label + '</label><textarea id="' + id + '" rows="8" style="width:100%" placeholder="' + ph + '"></textarea><div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:10px">' + btns + "</div>" + (note ? '<p class="muted" style="margin-top:8px">' + note + "</p>" : "") + "</div>"; }
  function kv(rows) { return rows.filter(function (r) { return r[1] !== "" && r[1] != null; }).map(function (r) { return '<div class="rule"><b>' + esc(r[0]) + '</b><span class="muted" style="word-break:break-all;max-width:70%;text-align:right">' + esc(r[1]) + "</span></div>"; }).join(""); }
  function card(title, inner, note) { return '<div class="card mt"><header><h2>' + title + "</h2>" + (note ? '<span class="muted">' + note + "</span>" : "") + "</header>" + inner + "</div>"; }
  function copyBtn(txt, label) { return '<button class="btn" data-copy="' + esc(txt) + '" type="button">' + (label || "Copy") + "</button>"; }
  function bind(root) {
    root.addEventListener("click", function (e) {
      var b = e.target.closest("[data-copy]"); if (!b) return; var v = b.getAttribute("data-copy"), old = b.textContent;
      function done() { b.textContent = "Copied"; setTimeout(function () { b.textContent = old; }, 1300); }
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(v).then(done, function () { prompt("Copy", v); }); else prompt("Copy", v);
    });
  }
  function download(name, text) { var u = URL.createObjectURL(new Blob([text], { type: "text/plain" })), a = document.createElement("a"); a.href = u; a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(u); }, 400); }
  function dnsRaw(name, type) { return h().timed("https://dns.google/resolve?name=" + encodeURIComponent(name) + "&type=" + type, 9000).then(function (r) { return r.json(); }).catch(function () { return null; }); }
  function txt(d) { return h().dns(d, "TXT"); }
  function hex(buf) { return [].map.call(new Uint8Array(buf), function (b) { return ("0" + b.toString(16)).slice(-2); }).join(""); }
  function sha(alg, data) { return crypto.subtle.digest(alg, data).then(hex); }
  function enc(s) { return new TextEncoder().encode(s); }
  function fmtDate(s) { return s ? String(s).slice(0, 10) : ""; }

  var TOOLS = {};

  /* ---- domains ---- */
  TOOLS.subs = function (pre, body, out) {
    body.innerHTML = fld("t", "Domain", "yourcompany.com", "Find subdomains", "Reads public certificate logs (crt.sh). Only use domains you own or may assess.");
    run(body, pre, function (v) {
      var d = h().cleanDomain(v); if (!d) return out.innerHTML = card("Subdomains", '<div class="empty">Enter a domain like example.com.</div>');
      out.innerHTML = card("Subdomains", '<p class="muted">Searching certificate logs for ' + esc(d) + "…</p>");
      h().subdomains(d).then(function (s) {
        if (!s) return out.innerHTML = card("Subdomains", '<p class="muted">The certificate service (crt.sh) is busy or down right now. Try again in a few minutes.</p>');
        out.innerHTML = card(s.length + " subdomains", '<div style="display:flex;gap:10px;margin-bottom:10px">' + copyBtn(s.join("\n"), "Copy all") + '<button class="btn" data-dl type="button">Download list</button></div><div class="tags">' + s.slice(0, 300).map(function (x) { return '<a class="pill" href="#/lookup/' + esc(x) + '">' + esc(x) + "</a>"; }).join("") + "</div>" + (s.length > 300 ? '<p class="muted">Showing 300 of ' + s.length + ". Download the list for all.</p>" : ""));
        out.querySelector("[data-dl]").onclick = function () { download(d + "-subdomains.txt", s.join("\n")); };
      });
    });
  };
  TOOLS.dnsq = function (pre, body, out) {
    body.innerHTML = '<div class="card"><form data-f class="sub"><label class="sr" for="t">Name</label><input id="t" placeholder="example.com" required><select id="ty" aria-label="Record type">' + ["ALL", "A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "SRV", "DS", "DNSKEY"].map(function (t) { return "<option>" + t + "</option>"; }).join("") + '</select><button class="btn pri" type="submit">Look up</button></form><p class="muted">Uses Google public DNS. Pick ALL for the common records at once.</p></div>';
    run(body, pre, function (v) {
      var name = String(v).trim().replace(/\.$/, "").toLowerCase(), ty = body.querySelector("#ty").value, types = ty === "ALL" ? ["A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA"] : [ty];
      if (!/^[a-z0-9_.-]+$/.test(name)) return out.innerHTML = card("DNS", '<div class="empty">Enter a valid name.</div>');
      out.innerHTML = card("DNS", '<p class="muted">Asking…</p>');
      Promise.all(types.map(function (t) { return dnsRaw(name, t).then(function (j) { return [t, j]; }); })).then(function (rs) {
        out.innerHTML = rs.map(function (r) { var j = r[1], a = (j && j.Answer) || []; return card(r[0], a.length ? a.map(function (x) { return '<div class="rule"><span class="mono" style="word-break:break-all">' + esc(String(x.data).replace(/^"|"$/g, "")) + '</span><span class="muted">TTL ' + x.TTL + "</span></div>"; }).join("") : '<p class="muted">' + (j ? (j.Status === 3 ? "Name does not exist." : "No records.") : "No answer.") + "</p>"); }).join("");
      });
    });
  };
  TOOLS.certs = function (pre, body, out) {
    body.innerHTML = fld("t", "Domain", "yourcompany.com", "List certificates", "Certificate transparency logs show every public certificate issued, which exposes forgotten hosts and rogue certificates.");
    run(body, pre, function (v) {
      var d = h().cleanDomain(v); if (!d) return out.innerHTML = card("Certificates", '<div class="empty">Enter a domain like example.com.</div>');
      out.innerHTML = card("Certificates", '<p class="muted">Searching…</p>');
      h().certrows(d).then(function (j) {
        var seen = {}, l = j.filter(function (c) { var k = c.serial_number; if (seen[k]) return false; seen[k] = 1; return true; }).sort(function (a, b) { return a.not_before < b.not_before ? 1 : -1; });
        var soon = l.filter(function (c) { var dd = (Date.parse(c.not_after) - Date.now()) / 864e5; return dd > 0 && dd < 30; }).length;
        out.innerHTML = card(l.length + " certificates", (!l.length ? '<p class="muted">None listed under this exact name. Sites hosted on a shared service (like github.io or a CDN) use one wildcard certificate for the whole service, so a single site may not appear. Try the parent domain, for example github.io.</p>' : "") + (soon ? '<p><span class="sev high">' + soon + " expire within 30 days</span></p>" : "") + l.slice(0, 60).map(function (c) { return '<div class="rule"><b style="word-break:break-all">' + esc(String(c.name_value).split("\n")[0]) + '</b><span class="muted">' + esc(fmtDate(c.not_before)) + " to " + esc(fmtDate(c.not_after)) + '</span><span class="muted" style="flex:1 1 100%;order:3;font-weight:400">' + esc((c.issuer_name || "").replace(/^.*O=([^,]+).*$/, "$1")) + "</span></div>"; }).join("") + (l.length > 60 ? '<p class="muted">Showing the newest 60.</p>' : ""));
      }).catch(function () { out.innerHTML = card("Certificates", '<p class="muted">The certificate service (crt.sh) is busy or down right now. Try again in a few minutes.</p>'); });
    });
  };
  TOOLS.rdap = function (pre, body, out) {
    body.innerHTML = fld("t", "Domain or IP", "example.com or 8.8.8.8", "Look up registration", "Uses RDAP, the modern replacement for WHOIS. Some endings hide owner details.");
    run(body, pre, function (v) {
      v = String(v).trim().toLowerCase(); var ip = /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || /^[0-9a-f:]+:[0-9a-f:]+$/.test(v), d = ip ? v : h().cleanDomain(v);
      if (!d) return out.innerHTML = card("Registration", '<div class="empty">Enter a domain or an IP address.</div>');
      out.innerHTML = card("Registration", '<p class="muted">Asking RDAP…</p>');
      h().timed("https://rdap.org/" + (ip ? "ip/" : "domain/") + encodeURIComponent(d), 15000).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) {
        var ev = {}; (j.events || []).forEach(function (e) { ev[e.eventAction] = e.eventDate; });
        var ents = (j.entities || []).map(function (e) { var n = ""; (e.vcardArray && e.vcardArray[1] || []).forEach(function (x) { if (x[0] === "fn") n = x[3]; }); return n ? (e.roles || []).join("/") + ": " + n : ""; }).filter(Boolean);
        out.innerHTML = card(esc(d), kv([["Name", j.ldhName || j.name || ""], ["Handle", j.handle || ""], ["Status", (j.status || []).join(", ")], ["Registered", fmtDate(ev.registration)], ["Last changed", fmtDate(ev["last changed"])], ["Expires", fmtDate(ev.expiration)], ["Name servers", (j.nameservers || []).map(function (n) { return n.ldhName; }).join(", ")], ["Range", j.startAddress ? j.startAddress + " to " + j.endAddress : ""], ["Country", j.country || ""], ["Contacts", ents.slice(0, 6).join("; ")]]) || '<p class="muted">No details returned.</p>', "RDAP");
      }).catch(function () { out.innerHTML = card("Registration", '<p class="muted">No registration record was returned. The ending may not support RDAP.</p>'); });
    });
  };
  TOOLS.mailsec = function (pre, body, out) {
    body.innerHTML = fld("t", "Domain", "yourcompany.com", "Check email security", "Checks the DNS records that stop other people sending email as you.");
    run(body, pre, function (v) {
      var d = h().cleanDomain(v); if (!d) return out.innerHTML = card("Email security", '<div class="empty">Enter a domain like example.com.</div>');
      out.innerHTML = card("Email security", '<p class="muted">Checking…</p>');
      var sel = ["google", "selector1", "selector2", "default", "k1", "s1", "mail", "dkim", "smtp", "mandrill", "mxvault"];
      Promise.all([txt(d), txt("_dmarc." + d), txt("_mta-sts." + d), txt("_smtp._tls." + d), txt("default._bimi." + d), h().dns(d, "MX"), Promise.all(sel.map(function (s) { return txt(s + "._domainkey." + d); }))]).then(function (r) {
        var spf = (r[0] || []).filter(function (t) { return /^v=spf1/i.test(t); })[0], dm = (r[1] || []).filter(function (t) { return /^v=DMARC1/i.test(t); })[0], mx = r[5] || [], dk = sel.filter(function (s, i) { return (r[6][i] || []).some(function (t) { return /p=[A-Za-z0-9+\/=]{20,}/.test(t); }); });
        var tag = function (k) { var m = dm && new RegExp("(?:^|;)\\s*" + k + "=([^;]+)", "i").exec(dm); return m ? m[1].trim() : ""; };
        var inc = spf ? (spf.match(/\b(include|a|mx|ptr|exists|redirect)[:=]?/gi) || []).length : 0;
        var rows = [
          ["SPF", spf ? (/-all/.test(spf) ? "good" : /~all/.test(spf) ? "ok" : "weak") : "missing", spf || "No SPF record. Anyone can claim to send as this domain.", spf && inc > 10 ? "More than 10 lookups, which breaks SPF." : ""],
          ["DMARC", dm ? (/p=reject/i.test(dm) ? "good" : /p=quarantine/i.test(dm) ? "ok" : "weak") : "missing", dm || "No DMARC record. Receivers cannot tell what to do with spoofed mail.", dm ? "Policy " + tag("p") + (tag("rua") ? ", reports to " + tag("rua") : ", no reports address") : ""],
          ["DKIM", dk.length ? "good" : "unknown", dk.length ? "Found selectors: " + dk.join(", ") : "No common selector found. This only tries eleven usual names.", ""],
          ["MTA-STS", (r[2] || []).length ? "good" : "missing", (r[2] || [])[0] || "Not set. Optional, forces TLS for inbound mail.", ""],
          ["TLS-RPT", (r[3] || []).length ? "good" : "missing", (r[3] || [])[0] || "Not set. Optional, reports delivery problems.", ""],
          ["BIMI", (r[4] || []).length ? "good" : "missing", (r[4] || [])[0] || "Not set. Optional, shows your logo in inboxes.", ""]
        ];
        out.innerHTML = card("Email security for " + esc(d), (mx.length ? "" : '<p class="muted">No mail servers (MX). If the domain sends no email, set SPF to v=spf1 -all and DMARC to p=reject.</p>') + rows.map(function (x) { return '<div class="rule"><b>' + x[0] + '</b><span class="sev ' + (x[1] === "good" ? "low" : x[1] === "ok" ? "medium" : x[1] === "unknown" ? "low" : "high") + '">' + x[1] + '</span><span class="muted" style="flex:1 1 100%;order:3;font-weight:400;word-break:break-all">' + esc(x[2]) + (x[3] ? " " + esc(x[3]) : "") + "</span></div>"; }).join(""));
      });
    });
  };

  /* ---- email and phone ---- */
  var DISP = "mailinator.com,guerrillamail.com,10minutemail.com,tempmail.com,temp-mail.org,yopmail.com,trashmail.com,throwawaymail.com,sharklasers.com,getnada.com,dispostable.com,maildrop.cc,fakeinbox.com,moakt.com,mohmal.com,emailondeck.com,mintemail.com,spamgourmet.com,mytemp.email,tempail.com".split(",");
  var FREE = "gmail.com,yahoo.com,outlook.com,hotmail.com,live.com,icloud.com,aol.com,proton.me,protonmail.com,gmx.com,mail.com,zoho.com,yandex.com".split(",");
  var ROLE = "admin,administrator,info,support,sales,contact,help,billing,noreply,no-reply,postmaster,webmaster,abuse,security,hr,office,team".split(",");
  /* Free per-address breach list from XposedOrNot (no key). The address is sent to them only when the button is pressed. */
  function xon(addr, box, btn) {
    btn.disabled = true; box.innerHTML = '<p class="muted">Asking XposedOrNot…</p>';
    h().timed("https://api.xposedornot.com/v1/check-email/" + encodeURIComponent(addr), 15000).then(function (r) {
      if (r.status === 429) throw "limit"; return r.json();
    }).then(function (j) {
      btn.disabled = false; var l = j && j.breaches && j.breaches[0];
      if (!l || !l.length) { box.innerHTML = '<p><span class="sev low">not found</span> XposedOrNot has no breach on record for this address. That does not prove it was never exposed.</p>' + xonNote(); return; }
      box.innerHTML = '<p><span class="sev critical">found</span> This address appears in <b>' + l.length + '</b> known breaches. Change the password anywhere you used it and turn on two step sign in.</p><div class="tags">' + l.map(function (n) { return '<span class="pill">' + esc(n) + "</span>"; }).join("") + "</div>" + xonNote();
    }).catch(function (e) {
      btn.disabled = false;
      box.innerHTML = '<p class="muted">' + (e === "limit" ? "XposedOrNot allows about 25 checks an hour and 100 a day per visitor, and that limit was reached. Try later, or use Have I Been Pwned above." : "XposedOrNot did not answer. Try again in a minute.") + "</p>";
    });
  }
  function xonNote() { return '<p class="muted" style="margin-top:8px">Names only, no passwords. Data from <a href="https://xposedornot.com" target="_blank" rel="noopener noreferrer">XposedOrNot</a>. The address was sent to them when you pressed the button.</p>'; }
  /* Small MD5, needed only to look up a Gravatar (Gravatar addresses profiles by the MD5 of the email). Not used for security. */
  function md5(str) {
    function rl(n, c) { return (n << c) | (n >>> (32 - c)); }
    function add(x, y) { var l = (x & 0xFFFF) + (y & 0xFFFF), m = (x >> 16) + (y >> 16) + (l >> 16); return (m << 16) | (l & 0xFFFF); }
    function cmn(q, a, b, x, s, t) { return add(rl(add(add(a, q), add(x, t)), s), b); }
    function ff(a, b, c, d, x, s, t) { return cmn((b & c) | (~b & d), a, b, x, s, t); } function gg(a, b, c, d, x, s, t) { return cmn((b & d) | (c & ~d), a, b, x, s, t); }
    function hh(a, b, c, d, x, s, t) { return cmn(b ^ c ^ d, a, b, x, s, t); } function ii(a, b, c, d, x, s, t) { return cmn(c ^ (b | ~d), a, b, x, s, t); }
    var bytes = unescape(encodeURIComponent(str)), n = bytes.length, w = [], i;
    for (i = 0; i < n; i++) w[i >> 2] |= bytes.charCodeAt(i) << ((i % 4) * 8);
    w[n >> 2] |= 0x80 << ((n % 4) * 8); w[(((n + 8) >> 6) + 1) * 16 - 2] = n * 8;
    var a = 1732584193, b = -271733879, c = -1732584194, d = 271733878;
    for (i = 0; i < w.length; i += 16) {
      var oa = a, ob = b, oc = c, od = d;
      a = ff(a, b, c, d, w[i], 7, -680876936); d = ff(d, a, b, c, w[i + 1], 12, -389564586); c = ff(c, d, a, b, w[i + 2], 17, 606105819); b = ff(b, c, d, a, w[i + 3], 22, -1044525330);
      a = ff(a, b, c, d, w[i + 4], 7, -176418897); d = ff(d, a, b, c, w[i + 5], 12, 1200080426); c = ff(c, d, a, b, w[i + 6], 17, -1473231341); b = ff(b, c, d, a, w[i + 7], 22, -45705983);
      a = ff(a, b, c, d, w[i + 8], 7, 1770035416); d = ff(d, a, b, c, w[i + 9], 12, -1958414417); c = ff(c, d, a, b, w[i + 10], 17, -42063); b = ff(b, c, d, a, w[i + 11], 22, -1990404162);
      a = ff(a, b, c, d, w[i + 12], 7, 1804603682); d = ff(d, a, b, c, w[i + 13], 12, -40341101); c = ff(c, d, a, b, w[i + 14], 17, -1502002290); b = ff(b, c, d, a, w[i + 15], 22, 1236535329);
      a = gg(a, b, c, d, w[i + 1], 5, -165796510); d = gg(d, a, b, c, w[i + 6], 9, -1069501632); c = gg(c, d, a, b, w[i + 11], 14, 643717713); b = gg(b, c, d, a, w[i], 20, -373897302);
      a = gg(a, b, c, d, w[i + 5], 5, -701558691); d = gg(d, a, b, c, w[i + 10], 9, 38016083); c = gg(c, d, a, b, w[i + 15], 14, -660478335); b = gg(b, c, d, a, w[i + 4], 20, -405537848);
      a = gg(a, b, c, d, w[i + 9], 5, 568446438); d = gg(d, a, b, c, w[i + 14], 9, -1019803690); c = gg(c, d, a, b, w[i + 3], 14, -187363961); b = gg(b, c, d, a, w[i + 8], 20, 1163531501);
      a = gg(a, b, c, d, w[i + 13], 5, -1444681467); d = gg(d, a, b, c, w[i + 2], 9, -51403784); c = gg(c, d, a, b, w[i + 7], 14, 1735328473); b = gg(b, c, d, a, w[i + 12], 20, -1926607734);
      a = hh(a, b, c, d, w[i + 5], 4, -378558); d = hh(d, a, b, c, w[i + 8], 11, -2022574463); c = hh(c, d, a, b, w[i + 11], 16, 1839030562); b = hh(b, c, d, a, w[i + 14], 23, -35309556);
      a = hh(a, b, c, d, w[i + 1], 4, -1530992060); d = hh(d, a, b, c, w[i + 4], 11, 1272893353); c = hh(c, d, a, b, w[i + 7], 16, -155497632); b = hh(b, c, d, a, w[i + 10], 23, -1094730640);
      a = hh(a, b, c, d, w[i + 13], 4, 681279174); d = hh(d, a, b, c, w[i], 11, -358537222); c = hh(c, d, a, b, w[i + 3], 16, -722521979); b = hh(b, c, d, a, w[i + 6], 23, 76029189);
      a = hh(a, b, c, d, w[i + 9], 4, -640364487); d = hh(d, a, b, c, w[i + 12], 11, -421815835); c = hh(c, d, a, b, w[i + 15], 16, 530742520); b = hh(b, c, d, a, w[i + 2], 23, -995338651);
      a = ii(a, b, c, d, w[i], 6, -198630844); d = ii(d, a, b, c, w[i + 7], 10, 1126891415); c = ii(c, d, a, b, w[i + 14], 15, -1416354905); b = ii(b, c, d, a, w[i + 5], 21, -57434055);
      a = ii(a, b, c, d, w[i + 12], 6, 1700485571); d = ii(d, a, b, c, w[i + 3], 10, -1894986606); c = ii(c, d, a, b, w[i + 10], 15, -1051523); b = ii(b, c, d, a, w[i + 1], 21, -2054922799);
      a = ii(a, b, c, d, w[i + 8], 6, 1873313359); d = ii(d, a, b, c, w[i + 15], 10, -30611744); c = ii(c, d, a, b, w[i + 6], 15, -1560198380); b = ii(b, c, d, a, w[i + 13], 21, 1309151649);
      a = ii(a, b, c, d, w[i + 4], 6, -145523070); d = ii(d, a, b, c, w[i + 11], 10, -1120210379); c = ii(c, d, a, b, w[i + 2], 15, 718787259); b = ii(b, c, d, a, w[i + 9], 21, -343485551);
      a = add(a, oa); b = add(b, ob); c = add(c, oc); d = add(d, od);
    }
    return [a, b, c, d].map(function (x) { var o = ""; for (var j = 0; j < 4; j++) o += ("0" + ((x >> (j * 8)) & 255).toString(16)).slice(-2); return o; }).join("");
  }
  /* Where an address shows up in public: a Gravatar profile, and GitHub users who list it. Sent only when the check runs. */
  function publicTraces(addr, out) {
    var box = document.createElement("div"); box.className = "card mt";
    box.innerHTML = '<header><h2>Where this address shows up in public</h2><span class="muted">asked now</span></header><div class="rule" id="pt-g"><b>Gravatar profile</b><span class="muted">checking…</span></div><div class="rule" id="pt-h"><b>GitHub users who list it</b><span class="muted">checking…</span></div>' +
      '<div class="rule"><b>Search the web</b><a class="btn" target="_blank" rel="noopener noreferrer" href="https://www.google.com/search?q=' + encodeURIComponent('"' + addr + '"') + '">Google the exact address</a></div>' +
      '<p class="muted" style="margin-top:8px">A person only shows up here if they chose to make the address public. Not being found does not mean the mailbox does not exist.</p>';
    out.appendChild(box);
    var hash = md5(addr);
    h().timed("https://en.gravatar.com/" + hash + ".json", 9000).then(function (r) { if (r.status === 404) return null; if (!r.ok) throw 0; return r.json(); }).then(function (j) {
      var e = j && j.entry && j.entry[0], el = box.querySelector("#pt-g"); if (!el) return;
      el.innerHTML = '<b>Gravatar profile</b>' + (e ? '<span><img alt="" width="36" height="36" style="border-radius:50%;vertical-align:middle;margin-right:8px" src="https://gravatar.com/avatar/' + hash + '?s=72"> ' + esc(e.displayName || e.preferredUsername || "profile") + '</span><a class="btn" target="_blank" rel="noopener noreferrer" href="' + esc(window.safeUrl(e.profileUrl || "https://gravatar.com/" + hash)) + '">Open</a>' : '<span class="pill">none found</span>');
    }).catch(function () { var el = box.querySelector("#pt-g"); if (el) el.innerHTML = '<b>Gravatar profile</b><span class="pill">could not check</span>'; });
    h().timed("https://api.github.com/search/users?q=" + encodeURIComponent(addr) + "+in:email&per_page=5", 9000).then(function (r) { if (!r.ok) throw 0; return r.json(); }).then(function (j) {
      var el = box.querySelector("#pt-h"); if (!el) return; var it = (j && j.items) || [];
      el.innerHTML = '<b>GitHub users who list it</b>' + (it.length ? '<span>' + it.map(function (x) { return '<a href="' + esc(window.safeUrl(x.html_url)) + '" target="_blank" rel="noopener noreferrer">' + esc(x.login) + "</a>"; }).join(", ") + "</span>" : '<span class="pill">none found</span>');
    }).catch(function () { var el = box.querySelector("#pt-h"); if (el) el.innerHTML = '<b>GitHub users who list it</b><span class="pill">could not check</span>'; });
  }
  TOOLS.email = function (pre, body, out) {
    body.innerHTML = fld("t", "Email address", "name@company.com", "Check address", "Checks the address and its domain. It does not tell you whether the mailbox exists or whether it appeared in a breach. Have I Been Pwned needs a paid key for a per-address check, so use their link below, or the free button that asks XposedOrNot instead.");
    run(body, pre, function (v) {
      v = String(v).trim().toLowerCase(); var m = /^([^\s@]+)@([a-z0-9.-]+\.[a-z]{2,})$/.exec(v);
      if (!m) return out.innerHTML = card("Email", '<div class="empty">That is not a valid email address.</div>');
      out.innerHTML = card("Email", '<p class="muted">Checking…</p>');
      Promise.all([h().dns(m[2], "MX"), txt(m[2]), txt("_dmarc." + m[2]), h().rdap(m[2])]).then(function (r) {
        var mx = r[0] || [], spf = (r[1] || []).some(function (t) { return /^v=spf1/i.test(t); }), dm = (r[2] || []).some(function (t) { return /^v=DMARC1/i.test(t); }), rd = r[3], age = rd && rd.created ? Math.round((Date.now() - Date.parse(rd.created)) / 864e5) : null;
        var flags = [];
        if (!mx.length) flags.push(["high", "The domain has no mail servers, so mail to this address would bounce."]);
        if (DISP.indexOf(m[2]) >= 0) flags.push(["high", "A disposable email service. Often used to hide identity."]);
        if (ROLE.indexOf(m[1]) >= 0) flags.push(["low", "A shared role address, not a person."]);
        if (age != null && age < 90) flags.push(["medium", "The domain is only " + age + " days old."]);
        if (!spf && !dm && mx.length) flags.push(["medium", "The domain has no SPF or DMARC, so it is easy to spoof."]);
        if (/[0-9]{5,}/.test(m[1]) || m[1].length > 28) flags.push(["low", "The name looks machine-generated."]);
        out.innerHTML = card(esc(v), kv([["Domain", m[2]], ["Mail servers", mx.join(", ") || "none"], ["Type", FREE.indexOf(m[2]) >= 0 ? "Free consumer mailbox" : DISP.indexOf(m[2]) >= 0 ? "Disposable" : "Company or custom domain"], ["Domain registered", rd ? fmtDate(rd.created) + (age != null ? " (" + age + " days ago)" : "") : "unknown"], ["Registrar", rd ? rd.registrar || "" : ""], ["SPF", spf ? "present" : "missing"], ["DMARC", dm ? "present" : "missing"]]) +
          (flags.length ? '<h4 style="margin:14px 0 6px">Things to notice</h4>' + flags.map(function (f) { return '<div class="rule"><span class="sev ' + (f[0] === "high" ? "critical" : f[0]) + '">' + f[0] + "</span><span>" + esc(f[1]) + "</span></div>"; }).join("") : '<p class="muted" style="margin-top:12px">Nothing unusual about the domain.</p>') +
          '<p style="margin-top:14px"><a class="btn" target="_blank" rel="noopener noreferrer" href="https://haveibeenpwned.com/account/' + encodeURIComponent(v) + '">Check this address on Have I Been Pwned</a> <button class="btn pri" data-xon type="button">Check breaches free</button></p><div id="xon"></div>');
        var xb = out.querySelector("[data-xon]"); if (xb) xb.onclick = function () { xon(v, out.querySelector("#xon"), xb); }; publicTraces(v, out);
      });
    });
  };
  TOOLS.headers = function (pre, body, out) {
    body.innerHTML = area("t", "Email headers", "Paste the full raw headers of a suspicious email (in most mail apps: Show original or View source)", '<button class="btn pri" data-go type="button">Analyse headers</button>', "Everything is read in your browser. Nothing is uploaded.");
    body.querySelector("[data-go]").onclick = function () {
      var raw = body.querySelector("#t").value.replace(/\r/g, ""), un = raw.replace(/\n[ \t]+/g, " "), L = un.split("\n"), hd = {}; var rec = [];
      L.forEach(function (l) { var i = l.indexOf(":"); if (i > 0) { var k = l.slice(0, i).toLowerCase(), v = l.slice(i + 1).trim(); if (k === "received") rec.push(v); else if (!hd[k]) hd[k] = v; } });
      if (!Object.keys(hd).length) return out.innerHTML = card("Headers", '<div class="empty">No headers found. Paste the raw headers, not the message body.</div>');
      var dom = function (s) { var m = /@([a-z0-9.-]+\.[a-z]{2,})/i.exec(s || ""); return m ? m[1].toLowerCase() : ""; };
      var ar = (hd["authentication-results"] || "") + " " + (hd["received-spf"] || ""), res = function (k) { var m = new RegExp(k + "=(\\w+)", "i").exec(ar); return m ? m[1].toLowerCase() : "not shown"; };
      var from = dom(hd.from), rp = dom(hd["return-path"]), rt = dom(hd["reply-to"]), flags = [];
      if (rp && from && rp !== from && !(rp.endsWith("." + from) || from.endsWith("." + rp))) flags.push(["high", "The sender domain (" + from + ") differs from the return path (" + rp + "). Common in spoofed mail."]);
      if (rt && from && rt !== from) flags.push(["medium", "Replies go to a different domain (" + rt + ") than the sender (" + from + ")."]);
      ["spf", "dkim", "dmarc"].forEach(function (k) { var r = res(k); if (r !== "pass" && r !== "not shown") flags.push(["high", k.toUpperCase() + " result is " + r + "."]); if (r === "not shown") flags.push(["low", k.toUpperCase() + " result is not in these headers."]); });
      var ips = []; rec.forEach(function (r) { (r.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || []).forEach(function (ip) { if (!/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip) && ips.indexOf(ip) < 0) ips.push(ip); }); });
      var hops = rec.slice().reverse().map(function (r, i) { var by = /by\s+([^\s;]+)/i.exec(r), fr = /from\s+([^\s;]+)/i.exec(r), tm = /;\s*(.+)$/.exec(r); return '<div class="rule"><b>Hop ' + (i + 1) + '</b><span class="muted">' + esc((fr ? fr[1] : "?") + " to " + (by ? by[1] : "?")) + '</span><span class="muted" style="flex:1 1 100%;order:3;font-weight:400">' + esc(tm ? tm[1] : "") + "</span></div>"; }).join("");
      out.innerHTML = card("Summary", kv([["From", hd.from], ["Return-Path", hd["return-path"]], ["Reply-To", hd["reply-to"]], ["Subject", hd.subject], ["Date", hd.date], ["Message-ID", hd["message-id"]], ["SPF", res("spf")], ["DKIM", res("dkim")], ["DMARC", res("dmarc")]])) +
        card("Things to notice", flags.length ? flags.map(function (f) { return '<div class="rule"><span class="sev ' + (f[0] === "high" ? "critical" : f[0]) + '">' + f[0] + "</span><span>" + esc(f[1]) + "</span></div>"; }).join("") : '<p class="muted">Nothing suspicious in the fields checked.</p>') +
        card("Route the message took", hops || '<p class="muted">No Received lines.</p>', "oldest first") +
        (ips.length ? card("Public IP addresses in the route", '<div class="tags">' + ips.map(function (ip) { return '<a class="pill" href="#/lookup/' + esc(ip) + '">' + esc(ip) + "</a>"; }).join("") + "</div>", "click to look up") : "");
    };
  };
  var CC = "1:United States or Canada (and other +1 regions),7:Russia or Kazakhstan,20:Egypt,27:South Africa,30:Greece,31:Netherlands,32:Belgium,33:France,34:Spain,36:Hungary,39:Italy,40:Romania,41:Switzerland,43:Austria,44:United Kingdom,45:Denmark,46:Sweden,47:Norway,48:Poland,49:Germany,51:Peru,52:Mexico,53:Cuba,54:Argentina,55:Brazil,56:Chile,57:Colombia,58:Venezuela,60:Malaysia,61:Australia,62:Indonesia,63:Philippines,64:New Zealand,65:Singapore,66:Thailand,81:Japan,82:South Korea,84:Vietnam,86:China,90:Turkey,91:India,92:Pakistan,93:Afghanistan,94:Sri Lanka,95:Myanmar,98:Iran,212:Morocco,213:Algeria,216:Tunisia,218:Libya,221:Senegal,233:Ghana,234:Nigeria,249:Sudan,251:Ethiopia,254:Kenya,255:Tanzania,256:Uganda,260:Zambia,263:Zimbabwe,351:Portugal,352:Luxembourg,353:Ireland,354:Iceland,358:Finland,359:Bulgaria,370:Lithuania,371:Latvia,372:Estonia,380:Ukraine,381:Serbia,385:Croatia,386:Slovenia,420:Czechia,421:Slovakia,852:Hong Kong,853:Macau,855:Cambodia,880:Bangladesh,886:Taiwan,960:Maldives,961:Lebanon,962:Jordan,963:Syria,964:Iraq,965:Kuwait,966:Saudi Arabia,967:Yemen,968:Oman,971:United Arab Emirates,972:Israel,973:Bahrain,974:Qatar,975:Bhutan,976:Mongolia,977:Nepal,992:Tajikistan,993:Turkmenistan,994:Azerbaijan,995:Georgia,996:Kyrgyzstan,998:Uzbekistan".split(",").reduce(function (o, x) { var i = x.indexOf(":"); o[x.slice(0, i)] = x.slice(i + 1); return o; }, {});
  /* Where to look for a number. The links open on click; nothing is sent from here. */
  function phoneLinks(digits) {
    var plus = "+" + digits, q = encodeURIComponent, g = function (t) { return "https://www.google.com/search?q=" + q(t); };
    var rows = [["WhatsApp", "https://wa.me/" + digits, "Opens a chat with this number if it has WhatsApp"], ["Telegram", "https://t.me/+" + digits, "Opens the number on Telegram if it is registered"], ["Google, exact number", g('"' + plus + '"'), "Pages that list this number"], ["Google, with spaces removed", g('"' + digits + '"'), "Same number written without the plus"], ["Facebook", "https://www.facebook.com/search/top/?q=" + q(plus), "Public posts and pages that mention it"]];
    return '<div class="card mt"><header><h2>Where to look for this number</h2></header>' + rows.map(function (r) { return '<div class="rule"><b>' + esc(r[0]) + '</b><span class="muted">' + esc(r[2]) + '</span><a class="btn" target="_blank" rel="noopener noreferrer" href="' + esc(window.safeUrl(r[1])) + '">Open</a></div>'; }).join("") + '<p class="muted" style="margin-top:8px">Nothing is sent from KRYPTIK. Each link opens that site in a new tab when you click it. Apps and sites may ask you to sign in.</p></div>';
  }
  TOOLS.phone = function (pre, body, out) {
    body.innerHTML = fld("t", "Phone number", "+971 50 123 4567", "Analyse number", "Works out the country from the calling code and checks the length. It cannot tell you who owns a number or whether it is a mobile or a landline.");
    var sub = body.querySelector("form.sub"), btn = sub && sub.querySelector("button");
    if (sub && btn) { var sel = document.createElement("select"); sel.id = "ph-cc"; sel.setAttribute("aria-label", "Country, if the number has no plus"); sel.innerHTML = '<option value="">Number starts with +</option>' + [["971", "United Arab Emirates +971"], ["94", "Sri Lanka +94"], ["91", "India +91"], ["92", "Pakistan +92"], ["966", "Saudi Arabia +966"], ["44", "United Kingdom +44"], ["1", "United States or Canada +1"], ["61", "Australia +61"], ["49", "Germany +49"], ["33", "France +33"], ["86", "China +86"], ["81", "Japan +81"], ["7", "Russia +7"], ["55", "Brazil +55"], ["234", "Nigeria +234"], ["27", "South Africa +27"], ["90", "Turkey +90"], ["20", "Egypt +20"]].map(function (c) { return '<option value="' + c[0] + '">' + c[1] + "</option>"; }).join(""); sub.insertBefore(sel, btn); }
    run(body, pre, function (v) {
      var raw = String(v).trim(), digits = raw.replace(/\D/g, ""), plus = raw.charAt(0) === "+" || raw.slice(0, 2) === "00", cc = body.querySelector("#ph-cc") && body.querySelector("#ph-cc").value;
      if (raw.slice(0, 2) === "00") digits = digits.slice(2);
      if (!plus && cc) { digits = cc + digits.replace(/^0+/, ""); plus = true; }
      if (!plus) return out.innerHTML = card("Phone", '<div class="empty">Start the number with + and the country code, such as +971 for the UAE, or pick the country from the list.</div>');
      var code = ""; for (var n = 3; n >= 1; n--) if (CC[digits.slice(0, n)]) { code = digits.slice(0, n); break; }
      var rest = digits.slice(code.length), notes = [];
      if (!code) notes.push(["high", "The calling code is not one this tool knows."]);
      if (digits.length < 8 || digits.length > 15) notes.push(["high", "A valid international number has between 8 and 15 digits. This one has " + digits.length + "."]);
      if (/^(\d)\1{6,}$/.test(rest)) notes.push(["medium", "A run of repeated digits, typical of fake numbers."]);
      if (/^(0123456|1234567|9876543)/.test(rest)) notes.push(["medium", "A simple sequence, often a placeholder."]);
      if (["1", "7"].indexOf(code) >= 0) notes.push(["low", "This code is shared by several countries, so the country cannot be named from it."]);
      out.innerHTML = card("Phone number", kv([["International format", "+" + digits], ["Calling code", code ? "+" + code : "unknown"], ["Country or region", CC[code] || "unknown"], ["Digits after the code", rest.length]]) + (notes.length ? '<h4 style="margin:14px 0 6px">Things to notice</h4>' + notes.map(function (f) { return '<div class="rule"><span class="sev ' + (f[0] === "high" ? "critical" : f[0]) + '">' + f[0] + "</span><span>" + esc(f[1]) + "</span></div>"; }).join("") : '<p class="muted" style="margin-top:12px">The length and code look plausible.</p>')) + phoneLinks(digits);
    });
  };

  /* ---- breaches ---- */
  TOOLS.breaches = function (pre, body, out) {
    body.innerHTML = '<div class="card"><div class="filters"><input id="q" placeholder="Search by name or domain" value="' + esc(pre || "") + '" style="flex:1"><select id="cl"><option value="">Any data type</option></select><select id="so"><option value="d">Newest first</option><option value="t">Trending: recent and large</option><option value="n">Most accounts first</option></select></div><p class="muted">Known breaches of services, not of individual people.</p></div><p class="muted" style="font-size:12px;margin:8px 0 0">Breach data: <a href="https://haveibeenpwned.com" target="_blank" rel="noopener noreferrer">Have I Been Pwned</a>, CC BY 4.0.</p>';
    out.innerHTML = card("Breaches", '<p class="muted">Loading the catalogue…</p>');
    h().breaches().then(function (all) {
      if (!all) return out.innerHTML = card("Breaches", '<p class="muted">The catalogue did not load. Try again in a minute.</p>');
      var cls = {}; all.forEach(function (b) { (b.DataClasses || []).forEach(function (c) { cls[c] = (cls[c] || 0) + 1; }); });
      body.querySelector("#cl").innerHTML = '<option value="">Any data type</option>' + Object.keys(cls).sort(function (a, b) { return cls[b] - cls[a]; }).slice(0, 40).map(function (c) { return "<option>" + esc(c) + "</option>"; }).join("");
      var shown = 12, act = "", NOW0 = Date.now();
      var clean = all.filter(function (b) { return !b.IsFabricated && !b.IsSpamList && !b.IsRetired; });
      var has = function (re) { return function (b) { return (b.DataClasses || []).some(function (c) { return re.test(c); }); }; };
      var CARDS = [
        ["new", "New this month", function (b) { return NOW0 - (Date.parse(b.AddedDate || b.BreachDate) || 0) < 30 * 864e5; }, "Breaches added to the public catalogue in the last 30 days. These are the ones attackers may still be using."],
        ["big", "100 million or more", function (b) { return b.PwnCount >= 1e8; }, "The very large breaches. A person with an old email address is likely to be in at least one of them."],
        ["pw", "Passwords", has(/^passwords$/i), "Passwords were part of the leak. Change reused passwords and turn on two step sign in."],
        ["ph", "Phone numbers", has(/phone numbers/i), "Phone numbers leaked. They are used for scam calls, text scams and SIM swap attempts."],
        ["ad", "Home addresses", has(/physical addresses/i), "Where people live was exposed. Useful to scammers and a safety risk for some people."],
        ["fin", "Payment and bank data", has(/credit card|bank account|payment|financial|salary|net worth/i), "Card, bank or payment details were exposed. Watch statements and ask the bank to replace the card."],
        ["hl", "Health data", has(/medical|health|prescription|drug|disease|biometric/i), "Health or biometric records leaked. This cannot be changed like a password, so the harm lasts."],
        ["gov", "Government IDs", has(/government|passport|national|social security|driver|tax/i), "ID numbers leaked. Used for identity theft and opening accounts in someone else's name."],
        ["dob", "Dates of birth", has(/dates of birth/i), "Birth dates leaked. Combined with a name and address they help impersonate someone."],
        ["ip", "IP addresses", has(/ip addresses/i), "Network addresses leaked. They show roughly where a person connects from."]
      ];
      var cardsBox = document.createElement("div"); cardsBox.className = "kpis mt"; cardsBox.id = "bz-cards"; body.appendChild(cardsBox);
      cardsBox.innerHTML = CARDS.map(function (c) { var m = clean.filter(c[2]); return '<button type="button" class="kpi bz-k" data-k="' + c[0] + '" aria-pressed="false" style="text-align:left;cursor:pointer"><b>' + m.length.toLocaleString() + "</b><span>" + esc(c[1]) + '</span><span class="muted" style="font-size:12px">' + (m.reduce(function (s, b) { return s + b.PwnCount; }, 0) / 1e9).toFixed(1) + " billion accounts</span></button>"; }).join("");
      cardsBox.onclick = function (e) { var k = e.target.closest("[data-k]"); if (!k) return; act = act === k.getAttribute("data-k") ? "" : k.getAttribute("data-k"); [].forEach.call(cardsBox.querySelectorAll("[data-k]"), function (x) { var on = x.getAttribute("data-k") === act; x.classList.toggle("on", on); x.setAttribute("aria-pressed", on ? "true" : "false"); }); draw(); if (act && out.scrollIntoView) out.scrollIntoView({ behavior: "smooth", block: "start" }); };
      function draw(reset) {
        if (reset !== false) shown = 12;
        var actC = CARDS.filter(function (x) { return x[0] === act; })[0];
        var q = body.querySelector("#q").value.toLowerCase().trim(), c = body.querySelector("#cl").value, so = body.querySelector("#so").value, now = Date.now();
        var l = all.filter(function (b) { return !b.IsFabricated && !b.IsSpamList && !b.IsRetired && (!q || (b.Name + " " + b.Title + " " + b.Domain).toLowerCase().indexOf(q) >= 0) && (!c || (b.DataClasses || []).indexOf(c) >= 0) && (!actC || actC[2](b)); });
        var added = function (b) { return Date.parse(b.AddedDate || b.BreachDate) || 0; };
        var trend = function (b) { return b.PwnCount * Math.exp(-((now - added(b)) / 864e5) / 60); };
        l.sort(function (a, b) { return so === "n" ? b.PwnCount - a.PwnCount : so === "t" ? trend(b) - trend(a) : added(b) - added(a); });
        var tot = l.reduce(function (s, b) { return s + b.PwnCount; }, 0), filtered = !!(q || c || actC);
        var head = filtered ? l.length + " breaches match, " + tot.toLocaleString() + " accounts" : (so === "n" ? "The biggest breaches" : so === "t" ? "Trending: recent and large breaches" : "The newest breaches");
        var big3 = actC ? l.slice().sort(function (a, b) { return b.PwnCount - a.PwnCount; }).slice(0, 3).map(function (b) { return esc(b.Title) + " (" + b.PwnCount.toLocaleString() + ")"; }).join(", ") : "";
        out.innerHTML = card(head, (actC ? '<div class="rule" style="display:block;border-left:3px solid var(--y);padding-left:12px"><b>' + esc(actC[1]) + "</b><p style=\"margin:4px 0\">" + esc(actC[3]) + '</p><p class="muted" style="margin:0">' + l.length.toLocaleString() + " breaches, " + tot.toLocaleString() + " accounts." + (big3 ? " Largest: " + big3 + "." : "") + "</p></div>" : "") + '<p class="muted" style="margin:8px 0 8px">Showing ' + Math.min(shown, l.length) + " of " + l.length.toLocaleString() + ". Search, pick a data type or change the order to find others.</p>" + l.slice(0, shown).map(function (b) {
          var d = new DOMParser().parseFromString(String(b.Description || ""), "text/html").body; var t = (d.textContent || "").slice(0, 400), fresh = now - added(b) < 14 * 864e5;
          return '<details class="rule" style="display:block"><summary style="cursor:pointer">' + (fresh ? '<span class="pill grn">new</span> ' : "") + '<b>' + esc(b.Title) + '</b> <span class="muted">' + esc(b.Domain || "") + " " + esc(fmtDate(b.BreachDate)) + ", " + b.PwnCount.toLocaleString() + ' accounts</span></summary><p class="muted" style="margin-top:8px">' + esc(t) + '</p><div class="tags">' + (b.DataClasses || []).map(function (x) { return '<span class="pill">' + esc(x) + "</span>"; }).join("") + "</div></details>";
        }).join("") + (l.length > shown ? '<p style="margin-top:12px"><button class="btn" data-more type="button">Show ' + Math.min(25, l.length - shown) + " more</button></p>" : ""));
        var mb = out.querySelector("[data-more]"); if (mb) mb.onclick = function () { shown += 25; draw(false); };
      }
      body.addEventListener("input", function () { draw(); }); body.addEventListener("change", function () { draw(); }); draw();
    });
  };
  TOOLS.pwd = function (pre, body, out) {
    body.innerHTML = '<div class="card"><form data-f class="sub"><label class="sr" for="t">Password</label><input id="t" type="password" placeholder="Type a password to test" autocomplete="off" required><button class="btn pri" type="submit">Check</button></form><p class="muted">Only the first five characters of a one-way hash leave your browser (a method called k-anonymity), so the password itself is never sent. Even so, test a similar password, not one you use today.</p></div>';
    run(body, "", function (v) {
      out.innerHTML = card("Password check", '<p class="muted">Checking…</p>');
      sha("SHA-1", enc(v)).then(function (hs) { var u = hs.toUpperCase(); return h().timed("https://api.pwnedpasswords.com/range/" + u.slice(0, 5), 12000).then(function (r) { return r.text(); }).then(function (t) { var hit = t.split("\n").filter(function (l) { return l.slice(0, 35) === u.slice(5); })[0]; return hit ? parseInt(hit.split(":")[1], 10) : 0; }); }).then(function (n) {
        var weak = v.length < 12 ? "It is also short. Aim for 14 or more characters." : "";
        out.innerHTML = card("Password check", n ? '<p><span class="sev critical">found</span> This password has appeared in <b>' + n.toLocaleString() + "</b> known breaches. Never use it. " + esc(weak) + "</p>" : '<p><span class="sev low">not found</span> It is not in the known breach list. That does not make it strong. ' + esc(weak) + "</p>");
      }).catch(function () { out.innerHTML = card("Password check", '<p class="muted">The check did not answer. Try again.</p>'); });
    });
  };

  /* ---- files and text ---- */
  TOOLS.extract = function (pre, body, out) {
    body.innerHTML = area("t", "Text", "Paste a report, email or log. IPs, domains, URLs, emails, hashes and CVEs are pulled out.", '<button class="btn pri" data-go type="button">Extract indicators</button>', "Defanged text such as hxxp and [.] is understood.");
    body.querySelector("[data-go]").onclick = function () {
      var t = body.querySelector("#t").value.replace(/\[\.\]|\(\.\)|\[dot\]/gi, ".").replace(/hxxp/gi, "http").replace(/\[@\]|\[at\]/gi, "@"), U = function (a) { return a.filter(function (x, i) { return a.indexOf(x) === i; }); };
      var s = {
        "IP addresses": U(t.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || []), "URLs": U((t.match(/https?:\/\/[^\s"'<>)\]]+/gi) || []).map(function (x) { return x.replace(/[.,;]+$/, ""); })),
        "Email addresses": U((t.match(/\b[\w.+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+\b/gi) || []).map(function (x) { return x.toLowerCase(); })), "SHA-256": U((t.match(/\b[a-f0-9]{64}\b/gi) || []).map(function (x) { return x.toLowerCase(); })),
        "SHA-1": U((t.match(/\b[a-f0-9]{40}\b/gi) || []).map(function (x) { return x.toLowerCase(); })), "MD5": U((t.match(/\b[a-f0-9]{32}\b/gi) || []).map(function (x) { return x.toLowerCase(); })), "CVEs": U((t.match(/\bCVE-\d{4}-\d{4,}\b/gi) || []).map(function (x) { return x.toUpperCase(); }))
      };
      var mails = s["Email addresses"].map(function (e) { return e.split("@")[1]; }), urlh = s["URLs"].map(function (u) { return (u.split("/")[2] || "").toLowerCase().replace(/:\d+$/, ""); });
      s["Domains"] = U((t.match(/\b(?:[a-z0-9-]{1,63}\.)+[a-z]{2,}\b/gi) || []).map(function (x) { return x.toLowerCase(); }).filter(function (d) { return !/\.(exe|dll|js|ps1|bat|py|sh|png|jpg|gif|css|html|txt|pdf|zip)$/.test(d) && mails.indexOf(d) < 0 && urlh.indexOf(d) < 0 && !/^\d/.test(d); }));
      var all = []; Object.keys(s).forEach(function (k) { s[k].forEach(function (v) { all.push('"' + k + '","' + String(v).replace(/"/g, '""') + '"'); }); });
      out.innerHTML = card("Found " + all.length + " indicators", (all.length ? '<div style="display:flex;gap:10px;margin-bottom:10px">' + copyBtn("type,value\n" + all.join("\n"), "Copy as CSV") + '<button class="btn" data-dl type="button">Download CSV</button></div>' : '<div class="empty">Nothing found.</div>') + Object.keys(s).filter(function (k) { return s[k].length; }).map(function (k) { return '<h4 style="margin:12px 0 6px">' + k + " (" + s[k].length + ')</h4><div class="tags">' + s[k].slice(0, 200).map(function (v) { return /^\d+\.\d+\.\d+\.\d+$/.test(v) || (k === "Domains") ? '<a class="pill" href="#/lookup/' + esc(v) + '">' + esc(v) + "</a>" : '<span class="pill">' + esc(v.length > 70 ? v.slice(0, 70) + "…" : v) + "</span>"; }).join("") + "</div>"; }).join(""));
      var dl = out.querySelector("[data-dl]"); if (dl) dl.onclick = function () { download("indicators.csv", "type,value\n" + all.join("\n")); };
    };
  };
  TOOLS.defang = function (pre, body, out) {
    body.innerHTML = area("t", "Indicators", "Paste URLs, domains, IPs or emails, one or many", '<button class="btn pri" data-d type="button">Defang (make safe to share)</button><button class="btn" data-r type="button">Refang (make clickable again)</button>', "Defanging stops links and mail clients from acting on dangerous text, for example hxxps://evil[.]com.");
    function show(t, label) { out.innerHTML = card(label, '<pre class="code"><code id="o"></code></pre><div style="margin-top:8px">' + copyBtn(t) + "</div>"); out.querySelector("#o").textContent = t; }
    body.querySelector("[data-d]").onclick = function () { var t = body.querySelector("#t").value; show(t.replace(/https?:\/\//gi, function (m) { return m.replace(/^http/i, "hxxp"); }).replace(/\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b/gi, function (m) { return m.replace(/\./g, "[.]"); }).replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, "$1[.]$2[.]$3[.]$4").replace(/@/g, "[@]"), "Defanged"); };
    body.querySelector("[data-r]").onclick = function () { var t = body.querySelector("#t").value; show(t.replace(/\[\.\]|\(\.\)|\[dot\]/gi, ".").replace(/hxxp/gi, "http").replace(/\[@\]|\[at\]/gi, "@").replace(/\[:\]/g, ":"), "Refanged"); };
  };
  TOOLS.hash = function (pre, body, out) {
    body.innerHTML = '<div class="card"><label class="sr" for="t">Text</label><textarea id="t" rows="4" style="width:100%" placeholder="Type or paste text to hash, or choose a file below"></textarea><div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:10px"><button class="btn pri" data-go type="button">Hash the text</button><label class="btn" style="cursor:pointer">Choose a file<input id="f" type="file" style="display:none"></label></div><p class="muted" style="margin-top:8px">Files are hashed inside your browser and never uploaded. Up to about 500 MB.</p></div>';
    function show(name, buf) { Promise.all([sha("SHA-256", buf), sha("SHA-1", buf), sha("SHA-512", buf)]).then(function (r) { out.innerHTML = card(esc(name), r.map(function (x, i) { return '<div class="rule"><b>' + ["SHA-256", "SHA-1", "SHA-512"][i] + '</b><span class="mono" style="word-break:break-all;flex:1">' + x + "</span>" + copyBtn(x) + "</div>"; }).join("") + '<p style="margin-top:10px"><a class="btn" target="_blank" rel="noopener noreferrer" href="https://www.virustotal.com/gui/file/' + r[0] + '">Look up this SHA-256 on VirusTotal</a></p>'); }); }
    body.querySelector("[data-go]").onclick = function () { show("Text", enc(body.querySelector("#t").value)); };
    body.querySelector("#f").onchange = function (e) { var f = e.target.files[0]; if (!f) return; if (f.size > 5e8) return out.innerHTML = card("File", '<div class="empty">That file is too large for the browser.</div>'); out.innerHTML = card(esc(f.name), '<p class="muted">Hashing…</p>'); f.arrayBuffer().then(function (b) { show(f.name + " (" + f.size.toLocaleString() + " bytes)", b); }); };
  };
  TOOLS.decode = function (pre, body, out) {
    body.innerHTML = area("t", "Text to decode", "Paste an encoded string, a JWT, a timestamp or a URL", ["Base64 decode", "Base64 encode", "URL decode", "URL encode", "Hex decode", "ROT13", "HTML decode", "JWT", "Unix time"].map(function (x) { return '<button class="btn" data-op="' + x + '" type="button">' + x + "</button>"; }).join(""), "Runs entirely in your browser.");
    var ops = {
      "Base64 decode": function (s) { return decodeURIComponent(escape(atob(s.replace(/-/g, "+").replace(/_/g, "/").replace(/\s/g, "")))); }, "Base64 encode": function (s) { return btoa(unescape(encodeURIComponent(s))); },
      "URL decode": function (s) { return decodeURIComponent(s.replace(/\+/g, " ")); }, "URL encode": function (s) { return encodeURIComponent(s); },
      "Hex decode": function (s) { return s.replace(/0x|\\x|\s/g, "").match(/.{1,2}/g).map(function (b) { return String.fromCharCode(parseInt(b, 16)); }).join(""); },
      "ROT13": function (s) { return s.replace(/[a-z]/gi, function (c) { var b = c <= "Z" ? 65 : 97; return String.fromCharCode((c.charCodeAt(0) - b + 13) % 26 + b); }); },
      "HTML decode": function (s) { var d = document.createElement("textarea"); d.innerHTML = s; return d.value; },
      "JWT": function (s) { var p = s.trim().split("."); if (p.length < 2) throw 0; var j = function (x) { return JSON.stringify(JSON.parse(decodeURIComponent(escape(atob(x.replace(/-/g, "+").replace(/_/g, "/"))))), null, 2); }; var pl = JSON.parse(decodeURIComponent(escape(atob(p[1].replace(/-/g, "+").replace(/_/g, "/"))))); var tm = ["exp", "iat", "nbf"].filter(function (k) { return pl[k]; }).map(function (k) { return k + ": " + new Date(pl[k] * 1000).toISOString(); }).join("\n"); return "HEADER\n" + j(p[0]) + "\n\nPAYLOAD\n" + j(p[1]) + (tm ? "\n\nTIMES\n" + tm : "") + "\n\nThe signature is not checked."; },
      "Unix time": function (s) { var n = parseFloat(s); if (isNaN(n)) throw 0; var ms = n > 1e11 ? n : n * 1000; return new Date(ms).toISOString() + "\n" + new Date(ms).toString(); }
    };
    body.addEventListener("click", function (e) { var b = e.target.closest("[data-op]"); if (!b) return; var res; try { res = ops[b.getAttribute("data-op")](body.querySelector("#t").value); } catch (x) { res = "That text could not be processed with " + b.getAttribute("data-op") + "."; } out.innerHTML = card(esc(b.getAttribute("data-op")), '<pre class="code"><code id="o"></code></pre><div style="margin-top:8px">' + copyBtn(res) + "</div>"); out.querySelector("#o").textContent = res; });
  };
  TOOLS.urlx = function (pre, body, out) {
    body.innerHTML = fld("t", "URL", "https://example.com/login?id=1", "Analyse URL", "Looks at the link itself without visiting it.");
    run(body, pre, function (v) {
      var raw = String(v).trim().replace(/hxxp/i, "http").replace(/\[\.\]/g, "."), u; try { u = new URL(/^[a-z]+:\/\//i.test(raw) ? raw : "http://" + raw); } catch (e) { return out.innerHTML = card("URL", '<div class="empty">That is not a valid URL.</div>'); }
      var host = u.hostname, flags = [], tld = host.split(".").pop(), SHORT = "bit.ly,tinyurl.com,t.co,goo.gl,ow.ly,is.gd,buff.ly,rebrand.ly,cutt.ly,shorturl.at,tiny.cc,rb.gy".split(","), BADTLD = "zip,mov,top,xyz,click,tk,ml,ga,cf,gq,icu,cyou,rest,support,country,work,live".split(",");
      if (/^xn--|\.xn--/.test(host)) flags.push(["high", "The host uses punycode, which can hide look alike characters (an IDN homograph)."]);
      if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) flags.push(["high", "The link uses a raw IP address instead of a name."]);
      if (/@/.test(u.href.split("?")[0].replace(/^[a-z]+:\/\//i, "").split("/")[0])) flags.push(["high", "The link contains an @ sign, which can disguise the real destination."]);
      if (SHORT.indexOf(host) >= 0) flags.push(["medium", "A link shortener. The real destination is hidden."]);
      if (BADTLD.indexOf(tld) >= 0) flags.push(["medium", "The ending .'" + tld + "' is cheap and often abused."]);
      if (host.split(".").length > 4) flags.push(["medium", "Many subdomain levels, a common phishing pattern."]);
      if (u.href.length > 120) flags.push(["low", "A very long link."]);
      if (u.protocol === "http:") flags.push(["low", "Not encrypted (http)."]);
      if (/login|verify|secure|account|update|wallet|password/i.test(u.pathname + host)) flags.push(["low", "Contains words often used in phishing, such as login or verify."]);
      var params = []; u.searchParams.forEach(function (val, k) { params.push([k, val]); });
      out.innerHTML = card("URL breakdown", kv([["Scheme", u.protocol.replace(":", "")], ["Host", host], ["Port", u.port], ["Path", u.pathname], ["Fragment", u.hash]]) + (params.length ? '<h4 style="margin:12px 0 6px">Parameters</h4>' + kv(params) : "")) +
        card("Things to notice", flags.length ? flags.map(function (f) { return '<div class="rule"><span class="sev ' + (f[0] === "high" ? "critical" : f[0]) + '">' + f[0] + "</span><span>" + esc(f[1]) + "</span></div>"; }).join("") : '<p class="muted">Nothing unusual in the link itself. That does not prove the site is safe.</p>') +
        card("Safe to share", '<pre class="code"><code id="o"></code></pre><div style="display:flex;gap:10px;margin-top:8px"><a class="btn" href="#/lookup/' + esc(host) + '">Look up host</a><a class="btn" target="_blank" rel="noopener noreferrer" href="https://urlscan.io/search/#' + encodeURIComponent(host) + '">urlscan</a><a class="btn" target="_blank" rel="noopener noreferrer" href="https://www.virustotal.com/gui/domain/' + encodeURIComponent(host) + '">VirusTotal</a></div>');
      out.querySelector("#o").textContent = u.href.replace(/^http/i, "hxxp").replace(/\./g, "[.]");
    });
  };

  /* ---- search helpers ---- */
  TOOLS.dorks = function (pre, body, out) {
    body.innerHTML = fld("t", "Domain or company name", "yourcompany.com", "Build searches", "Builds ready-made searches that find your own exposed files, logins, keys, cloud storage and leaked code, grouped by what they find. Only search for domains you own or may assess. Each link opens in a new tab.");
    run(body, pre, function (v) {
      var d = h().cleanDomain(v) || String(v).trim(); if (!d) return; var q = encodeURIComponent, g = function (s) { return "https://www.google.com/search?q=" + q(s); }, qd = '"' + d + '"';
      /* [group, what it finds, [[name, google query]...]] */
      var GOOGLE = [
        ["Documents and data", "Files that were meant to stay inside", [
          ["Office documents", "site:" + d + " (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx OR filetype:csv)"],
          ["Marked confidential or internal", "site:" + d + ' ("confidential" OR "internal use only" OR "not for distribution" OR "do not share") (filetype:pdf OR filetype:docx OR filetype:xlsx)'],
          ["Spreadsheets with logins or emails", "site:" + d + ' (filetype:xls OR filetype:xlsx OR filetype:csv) ("username" OR "password" OR "email")'],
          ["Database exports", "site:" + d + " (ext:sql OR ext:db OR ext:dbf OR ext:mdb OR ext:sqlite)"],
          ["Backups and old copies", "site:" + d + " (ext:bak OR ext:old OR ext:backup OR ext:zip OR ext:tar OR ext:gz OR ext:7z OR ext:rar)"],
          ["Log files", "site:" + d + " (ext:log OR filetype:log)"],
          ["Open directory listings", "site:" + d + ' intitle:"index of"'],
          ["Invoices and contracts", "site:" + d + ' (intext:"invoice" OR intext:"contract" OR intext:"purchase order") (filetype:pdf OR filetype:xlsx)']]],
        ["Passwords and secrets", "Credentials and keys left in public files", [
          ["Passwords in files", "site:" + d + ' (filetype:txt OR filetype:log OR filetype:env OR filetype:cfg) "password"'],
          ["Environment files", "site:" + d + " (ext:env OR inurl:.env)"],
          ["Configuration files", "site:" + d + " (ext:cfg OR ext:conf OR ext:ini OR ext:yml OR ext:yaml OR ext:xml OR ext:properties) (intext:password OR intext:secret OR intext:token)"],
          ["Private keys", "site:" + d + ' (ext:pem OR ext:ppk OR ext:key OR "BEGIN RSA PRIVATE KEY" OR "BEGIN OPENSSH PRIVATE KEY")'],
          ["API keys and tokens in pages", "site:" + d + ' ("api_key" OR "apikey" OR "access_token" OR "client_secret" OR "secret_key")'],
          ["VPN and cloud credential files", "site:" + d + " (ext:ovpn OR inurl:credentials OR inurl:.aws OR inurl:.docker)"],
          ["WordPress configuration", "site:" + d + " (inurl:wp-config OR inurl:wp-config.php.bak)"]]],
        ["Login pages and admin panels", "Doors that should not face the internet", [
          ["Login and sign in pages", "site:" + d + " (inurl:login OR inurl:signin OR inurl:portal OR inurl:account)"],
          ["Admin panels", "site:" + d + " (inurl:admin OR inurl:administrator OR inurl:dashboard OR inurl:cpanel OR inurl:manage)"],
          ["Remote access and VPN", "site:" + d + ' (inurl:vpn OR inurl:remote OR inurl:citrix OR inurl:rdweb OR intitle:"Outlook Web App")'],
          ["Database tools", "site:" + d + " (inurl:phpmyadmin OR inurl:adminer OR intitle:phpMyAdmin)"],
          ["Monitoring and build tools", "site:" + d + ' (intitle:"Grafana" OR intitle:"Kibana" OR intitle:"Jenkins" OR intitle:"Zabbix" OR intitle:"Prometheus" OR intitle:"SonarQube")'],
          ["Webmail", "site:" + d + " (inurl:webmail OR inurl:mail OR inurl:owa OR inurl:roundcube)"]]],
        ["Development and test sites", "Unfinished copies of the real site", [
          ["Dev, test and staging", "site:" + d + " (inurl:dev OR inurl:staging OR inurl:test OR inurl:uat OR inurl:qa OR inurl:beta OR inurl:sandbox)"],
          ["Subdomains", "site:*." + d + " -www"],
          ["Exposed version control", "site:" + d + " (inurl:.git OR inurl:.svn OR inurl:.hg)"],
          ["PHP info and debug pages", "site:" + d + ' (intitle:phpinfo "PHP Version" OR inurl:debug OR inurl:phpinfo.php)'],
          ["Error messages", "site:" + d + ' ("sql syntax" OR "stack trace" OR "fatal error" OR "Warning: mysql" OR "Traceback (most recent call last)")'],
          ["Setup and install pages", "site:" + d + " (inurl:install OR inurl:setup OR inurl:installer) intext:install"]]],
        ["APIs", "Documentation and endpoints open to anyone", [
          ["API documentation", "site:" + d + ' (inurl:swagger OR inurl:api-docs OR inurl:openapi OR intitle:"Swagger UI")'],
          ["GraphQL", "site:" + d + " (inurl:graphql OR inurl:graphiql)"],
          ["Versioned API paths", "site:" + d + ' (inurl:"/api/v1" OR inurl:"/api/v2" OR inurl:"/rest/")'],
          ["Public Postman workspaces", "site:postman.com " + qd]]],
        ["Cloud storage", "Buckets and databases named after the company", [
          ["Amazon S3", "site:s3.amazonaws.com " + qd],
          ["Azure Blob storage", "site:blob.core.windows.net " + qd],
          ["Google Cloud Storage", "site:storage.googleapis.com " + qd],
          ["DigitalOcean Spaces", "site:digitaloceanspaces.com " + qd],
          ["Firebase databases", "site:firebaseio.com " + qd]]],
        ["Other websites that mention you", "Staff and partners sometimes share more than they should", [
          ["Pastes", qd + " (site:pastebin.com OR site:paste.ee OR site:justpaste.it OR site:rentry.co OR site:ghostbin.com)"],
          ["Trello boards", "site:trello.com " + qd],
          ["Shared Google Docs and Drive", "(site:docs.google.com OR site:drive.google.com) " + qd],
          ["Public Jira and Confluence", "(site:atlassian.net OR site:jira.com) " + qd],
          ["Code on other hosts", "(site:gitlab.com OR site:bitbucket.org OR site:gist.github.com OR site:codepen.io OR site:replit.com) " + qd],
          ["Shared slides and documents", "(site:slideshare.net OR site:scribd.com OR site:issuu.com) " + qd],
          ["Employee email addresses", '"@' + d + '" -site:' + d]]]
      ];
      var OTHER = [
        ["Code search", "Public code that names the company", [
          ["GitHub: passwords", "https://github.com/search?type=code&q=" + q(qd + " password")],
          ["GitHub: API keys and tokens", "https://github.com/search?type=code&q=" + q(qd + " (api_key OR secret OR token)")],
          ["GitHub: environment files", "https://github.com/search?type=code&q=" + q(qd + " filename:.env")],
          ["GitHub: cloud keys", "https://github.com/search?type=code&q=" + q(qd + " (AWS_SECRET_ACCESS_KEY OR AKIA)")],
          ["GitHub: private keys", "https://github.com/search?type=code&q=" + q(qd + ' "BEGIN RSA PRIVATE KEY"')],
          ["GitHub: database connection strings", "https://github.com/search?type=code&q=" + q(qd + " (jdbc: OR mongodb:// OR postgres://)")],
          ["GitHub: mail passwords", "https://github.com/search?type=code&q=" + q(qd + " smtp password")],
          ["Sourcegraph", "https://sourcegraph.com/search?q=" + q("context:global " + d)],
          ["grep.app", "https://grep.app/search?q=" + q(d)],
          ["PublicWWW, pages with this in the code", "https://publicwww.com/websites/" + q(qd) + "/"]]],
        ["Internet scanners", "What is reachable from outside", [
          ["Shodan: certificate names", "https://www.shodan.io/search?query=" + q('ssl:"' + d + '"')],
          ["Shodan: hostname", "https://www.shodan.io/search?query=" + q("hostname:" + d)],
          ["Censys hosts", "https://search.censys.io/search?resource=hosts&q=" + q(d)],
          ["FOFA", "https://en.fofa.info/result?qbase64=" + btoa('domain="' + d + '"')],
          ["ZoomEye", "https://www.zoomeye.ai/searchResult?q=" + q('site:"' + d + '"')],
          ["LeakIX, reported leaks", "https://leakix.net/search?scope=leak&q=" + q('"' + d + '"')]]],
        ["Cloud buckets and leaked data", "Indexes of open storage and leaked files", [
          ["GrayhatWarfare, open buckets", "https://buckets.grayhatwarfare.com/results/" + q(d)],
          ["Intelligence X", "https://intelx.io/?s=" + q(d)]]],
        ["History and certificates", "Old pages and every name ever issued a certificate", [
          ["Certificate logs (crt.sh)", "https://crt.sh/?q=" + q("%." + d)],
          ["Wayback Machine", "https://web.archive.org/web/*/" + d + "/*"],
          ["urlscan history", "https://urlscan.io/search/#domain:" + d],
          ["VirusTotal domain", "https://www.virustotal.com/gui/domain/" + d]]],
        ["Site health and technology", "What it runs and how well it is set up", [
          ["BuiltWith, technology used", "https://builtwith.com/" + d],
          ["Security headers", "https://securityheaders.com/?q=" + q(d) + "&followRedirects=on"],
          ["SSL Labs report", "https://www.ssllabs.com/ssltest/analyze.html?d=" + q(d)],
          ["Mozilla Observatory", "https://developer.mozilla.org/en-US/observatory/analyze?host=" + q(d)]]],
        ["Other search engines", "Different engines show different pages", [
          ["Bing: the domain", "https://www.bing.com/search?q=" + q(d)],
          ["DuckDuckGo: the domain", "https://duckduckgo.com/?q=" + q(d)],
          ["Yandex: the domain", "https://yandex.com/search/?text=" + q(d)]]]
      ];
      var btn = function (u) { return '<a class="btn" target="_blank" rel="noopener noreferrer" href="' + esc(u) + '">Open</a>'; };
      var grp = function (gr, mk, open) { return '<details class="card mt"' + (open ? " open" : "") + '><summary style="cursor:pointer"><b>' + esc(gr[0]) + '</b> <span class="muted">' + gr[2].length + " searches. " + esc(gr[1]) + "</span></summary>" + gr[2].map(mk).join("") + "</details>"; };
      var rowG = function (a) { return '<div class="rule"><b>' + esc(a[0]) + '</b><span style="display:flex;gap:8px">' + copyBtn(a[1], "Copy") + btn(g(a[1])) + "</span></div>"; };
      var rowO = function (a) { return '<div class="rule"><b>' + esc(a[0]) + "</b>" + btn(a[1]) + "</div>"; };
      var nG = GOOGLE.reduce(function (n, x) { return n + x[2].length; }, 0), nO = OTHER.reduce(function (n, x) { return n + x[2].length; }, 0);
      out.innerHTML = '<p class="muted mt">' + (nG + nO) + " ready-made searches for " + esc(d) + ". Open a group to see them. Google may ask you to confirm you are not a robot.</p>" +
        '<h3 class="mt" style="margin:14px 0 0">Google searches <span class="muted" style="font-weight:400">' + nG + "</span></h3>" + GOOGLE.map(function (x, i) { return grp(x, rowG, i === 0); }).join("") +
        '<h3 class="mt" style="margin:18px 0 0">Other sources <span class="muted" style="font-weight:400">' + nO + "</span></h3>" + OTHER.map(function (x, i) { return grp(x, rowO, i === 0); }).join("");
    });
  };

  /* shared: wire a single-field form, prefill and auto-run */
  function run(body, pre, fn) {
    var f = body.querySelector("form[data-f]"); if (!f) return; var inp = f.querySelector("input");
    f.onsubmit = function (e) { e.preventDefault(); fn(inp.value); };
    if (pre) { inp.value = pre; fn(pre); }
  }
  G.Osint2 = { md5: md5, publicTraces: publicTraces, phoneLinks: phoneLinks, phoneCountry: function (digits) { for (var n = 3; n >= 1; n--) if (CC[digits.slice(0, n)]) return { code: digits.slice(0, n), country: CC[digits.slice(0, n)] }; return null; }, u: { fld: fld, area: area, kv: kv, card: card, copyBtn: copyBtn, run: run, download: download, dnsRaw: dnsRaw }, run: function (tool, pre, body, out, ctx) { bind(body.parentNode); bind(out); var own = function (o, k) { return o && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : null; }; var f = own(TOOLS, tool) || (G.Osint3 && own(G.Osint3.tools, tool)); if (typeof f === "function") f(pre, body, out, ctx); } };
})();
