/* KRYPTIK Quick Check extras: CVE, email and hash checks, IOC extraction, defang, and a local decoder.
   Everything except the CVE and email lookups runs offline in the popup. */
(function (G) {
  "use strict";
  var C = typeof module !== "undefined" && module.exports ? require("./checker.js") : G.KryptikCheck;

  /* ---------- entry point used by the popup and the right click menu ---------- */
  function checkAny(input, opts) {
    var p = typeof input === "string" ? C.parseInput(input) : input;
    if (p.error) return Promise.resolve({ error: p.error });
    if (p.type === "cve") return checkCve(p, opts);
    if (p.type === "email") return checkEmail(p, opts);
    if (p.type === "hash") return Promise.resolve(hashInfo(p));
    return C.check(p, opts);
  }

  /* ---------- CVE ---------- */
  function checkCve(p, opts) {
    var get = C.makeGet(opts.fetch, 20000), id = p.id, failed = [];
    var nvd = get("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + id).then(function (r) { if (!r.ok) throw 0; return r.json(); }).catch(function () { failed.push("NVD"); return null; });
    var epss = get("https://api.first.org/data/v1/epss?cve=" + id).then(function (r) { return r.json(); }).catch(function () { failed.push("FIRST EPSS"); return null; });
    var kev = opts.kevUrl ? get(opts.kevUrl).then(function (r) { if (!r.ok) throw 0; return r.json(); }).catch(function () { failed.push("CISA KEV (KRYPTIK data)"); return null; }) : Promise.resolve(null);
    return Promise.all([nvd, epss, kev]).then(function (r) {
      var c = r[0] && r[0].vulnerabilities && r[0].vulnerabilities[0] ? r[0].vulnerabilities[0].cve : null;
      var e = r[1] && r[1].data && r[1].data[0], k = (r[2] || []).filter(function (x) { return x.id === id; })[0];
      var d = c ? (c.descriptions || []).filter(function (x) { return x.lang === "en"; })[0] : null;
      var m = c && c.metrics ? (c.metrics.cvssMetricV40 || c.metrics.cvssMetricV31 || c.metrics.cvssMetricV30 || [])[0] : null, cv = m ? m.cvssData : null;
      var out = { type: "cve", id: id, host: id, input: id, found: !!(c || e || k), failed: failed,
        cvss: cv ? { score: cv.baseScore, severity: String(cv.baseSeverity || "").toLowerCase(), vector: cv.vectorString || "" } : null,
        desc: d ? d.value : (k ? k.desc || "" : ""), published: c ? (c.published || "").slice(0, 10) : "", modified: c ? (c.lastModified || "").slice(0, 10) : "",
        cwe: c && c.weaknesses && c.weaknesses[0] && c.weaknesses[0].description[0] ? c.weaknesses[0].description[0].value : (k && k.cwes ? k.cwes.join(", ") : ""),
        epss: e ? { prob: +e.epss, pct: +e.percentile } : (k && k.epss != null ? { prob: k.epss, pct: k.pct } : null),
        kev: k ? { added: k.added, due: k.due, ransom: !!k.ransom, name: k.name, vendor: k.vendor, product: k.product } : null };
      out.confidenceNote = failed.length ? "Some sources did not answer: " + failed.join(", ") + "." : "";
      return out;
    });
  }

  /* ---------- email ---------- */
  function txt(get, name) {
    return get("https://dns.google/resolve?name=" + encodeURIComponent(name) + "&type=TXT").then(function (r) { return r.json(); }).then(function (j) {
      return (j.Answer || []).filter(function (a) { return a.type === 16; }).map(function (a) { return String(a.data).replace(/^"|"$/g, "").replace(/" "/g, ""); });
    }).catch(function () { return null; });
  }
  function checkEmail(p, opts) {
    var domain = p.host, get = C.makeGet(opts.fetch, 9000);
    var mx = get("https://dns.google/resolve?name=" + encodeURIComponent(domain) + "&type=MX").then(function (r) { return r.json(); }).then(function (j) { return (j.Answer || []).filter(function (a) { return a.type === 15; }).map(function (a) { return String(a.data).split(" ").pop().replace(/\.$/, ""); }); }).catch(function () { return null; });
    return Promise.all([C.check(C.parseInput(domain), opts), mx, txt(get, domain), txt(get, "_dmarc." + domain)]).then(function (r) {
      var out = r[0]; if (out.error) return out;
      var mxs = r[1], spf = (r[2] || []).filter(function (t) { return /^v=spf1/i.test(t); })[0] || "", dm = (r[3] || []).filter(function (t) { return /^v=DMARC1/i.test(t); })[0] || "";
      var pol = /;\s*p=(\w+)/i.exec(dm), all = /([+\-~?])all\b/.exec(spf);
      out.type = "email"; out.email = p.email; out.input = p.email; out.host = domain;
      out.mail = { mx: mxs || [], spf: spf ? (all ? { "-": "strict (-all)", "~": "soft fail (~all)", "?": "neutral (?all)", "+": "allows anyone (+all)" }[all[1]] : "present") : "none", dmarc: dm ? (pol ? "policy " + pol[1].toLowerCase() : "present") : "none" };
      if (mxs === null || r[2] === null) out.failed.push("mail DNS");
      else {
        if (!mxs.length) out.signals.push({ sev: "medium", text: "The domain has no mail servers, so a real person could not be reached or reply from it." });
        if (!spf) out.signals.push({ sev: "low", text: "No SPF record: anyone can send mail pretending to be this domain." });
        else if (all && all[1] === "+") out.signals.push({ sev: "high", text: "The SPF record allows any server to send mail for this domain." });
        if (!dm) out.signals.push({ sev: "low", text: "No DMARC record: the domain does not tell receivers to reject forged mail." });
      }
      C.score(out);
      return out;
    });
  }

  /* ---------- hash ---------- */
  function hashInfo(p) {
    var n = p.hash.length, algo = { 32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512" }[n], h = p.hash;
    return { type: "hash", host: h, input: h, algo: algo, links: [
      ["VirusTotal", "https://www.virustotal.com/gui/file/" + h],
      ["MalwareBazaar", "https://bazaar.abuse.ch/browse.php?search=" + (n === 64 ? "sha256%3A" : n === 32 ? "md5%3A" : n === 40 ? "sha1%3A" : "") + h],
      ["Hybrid Analysis", "https://www.hybrid-analysis.com/search?query=" + h]] };
  }

  /* ---------- defang and IOC extraction ---------- */
  var RE = {
    url: /\bhttps?:\/\/[^\s"'<>)\]}]+/gi,
    email: /\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b/g,
    ip: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
    cve: /\bCVE-\d{4}-\d{4,}\b/gi,
    hash: /\b(?:[a-f0-9]{128}|[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi,
    domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi
  };
  var FILE_EXT = "exe,dll,sys,bat,cmd,ps1,vbs,js,jse,json,txt,log,csv,xml,html,htm,php,asp,aspx,jsp,py,rb,pl,sh,jar,zip,rar,7z,gz,tar,tgz,iso,img,doc,docx,xls,xlsx,ppt,pptx,pdf,rtf,png,jpg,jpeg,gif,bmp,svg,ico,tmp,dat,bin,cfg,ini,conf,lnk,msi,apk,ipa,dmg,pkg,deb,rpm,md,yml,yaml,css,ts,so,pem,key,crt,cer".split(",");
  function refang(t) { return String(t).replace(/hxxp/gi, "http").replace(/\[\.\]|\(\.\)|\[dot\]/gi, ".").replace(/\[:\]/g, ":").replace(/\[@\]|\[at\]/gi, "@"); }
  function defang(t) {
    t = refang(t);
    var out = t.replace(RE.url, function (u) { return u.replace(/^http/i, "hxxp").replace(/\./g, "[.]"); });
    out = out.replace(RE.email, function (e) { return e.replace("@", "[@]").replace(/\./g, "[.]"); });
    out = out.replace(RE.ip, function (ip) { return ip.replace(/\./g, "[.]"); });
    return out.replace(RE.domain, function (d, off, str) {
      var tld = d.split(".").pop().toLowerCase(); if (FILE_EXT.indexOf(tld) >= 0 || d.indexOf("[") >= 0) return d;
      var before = str.slice(Math.max(0, off - 2), off); if (/\[$|@$/.test(before) || /[\[\]]/.test(str.charAt(off + d.length))) return d;
      return d.replace(/\./g, "[.]");
    });
  }
  function isPrivate(ip) { return /^(10\.|127\.|192\.168\.|169\.254\.|0\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip); }
  // Returns [{type, value}] in order found, de duplicated. Private addresses are skipped and counted.
  function extractIocs(text, max) {
    var t = refang(text), seen = {}, out = [], skipped = 0, cut = t;
    function add(type, v) { var k = type + "|" + v.toLowerCase(); if (seen[k]) return; seen[k] = 1; out.push({ type: type, value: v }); }
    (t.match(RE.url) || []).forEach(function (u) { add("url", u.replace(/[.,;:]+$/, "")); });
    cut = cut.replace(RE.url, " ");
    (cut.match(RE.email) || []).forEach(function (e) { add("email", e); }); cut = cut.replace(RE.email, " ");
    (cut.match(RE.cve) || []).forEach(function (c) { add("cve", c.toUpperCase()); }); cut = cut.replace(RE.cve, " ");
    (cut.match(RE.hash) || []).forEach(function (h) { add("hash", h.toLowerCase()); }); cut = cut.replace(RE.hash, " ");
    (cut.match(RE.ip) || []).forEach(function (ip) { if (isPrivate(ip)) skipped++; else add("ip", ip); }); cut = cut.replace(RE.ip, " ");
    (cut.match(RE.domain) || []).forEach(function (d) {
      var tld = d.split(".").pop().toLowerCase(); if (FILE_EXT.indexOf(tld) >= 0) return; if (/^\d+$/.test(tld)) return; add("domain", d.toLowerCase());
    });
    var total = out.length; if (max && out.length > max) out = out.slice(0, max);
    return { items: out, total: total, skippedPrivate: skipped };
  }

  /* ---------- local decoder (never sends anything) ---------- */
  function bytesToText(u8) {
    var n = u8.length, z = 0, i; for (i = 1; i < Math.min(n, 400); i += 2) if (u8[i] === 0) z++;
    var utf16 = (n >= 2 && ((u8[0] === 0xff && u8[1] === 0xfe))) || (n >= 4 && z > Math.min(n, 400) / 4);
    try { return utf16 ? new TextDecoder("utf-16le").decode(u8).replace(/^\ufeff/, "") : new TextDecoder("utf-8", { fatal: true }).decode(u8); }
    catch (e) { var s = ""; for (i = 0; i < n; i++) s += String.fromCharCode(u8[i]); return s; }
  }
  function printable(s) { if (!s.length) return 0; var ok = 0; for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || c >= 160) ok++; } return ok / s.length; }
  function b64bytes(s) {
    s = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "=";
    var bin = atob(s), u = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u;
  }
  function inflate(u8, fmt) {
    if (typeof DecompressionStream === "undefined") return Promise.resolve(null);
    var ds = new DecompressionStream(fmt), w = ds.writable.getWriter(); w.write(u8); w.close();
    return new Response(ds.readable).arrayBuffer().then(function (b) { return new Uint8Array(b); }).catch(function () { return null; });
  }
  function entropy(u8) { var f = {}, i, e = 0; for (i = 0; i < u8.length; i++) f[u8[i]] = (f[u8[i]] || 0) + 1; Object.keys(f).forEach(function (k) { var p = f[k] / u8.length; e -= p * Math.log2(p); }); return e; }
  function fromBytes(u8, label) { // returns a promise of {name, text} or {name, binary}
    var gz = u8.length > 2 && u8[0] === 0x1f && u8[1] === 0x8b, zl = u8.length > 2 && u8[0] === 0x78 && (u8[1] === 0x01 || u8[1] === 0x5e || u8[1] === 0x9c || u8[1] === 0xda);
    if (gz || zl) return inflate(u8, gz ? "gzip" : "deflate").then(function (d) { return d ? { name: label + " then " + (gz ? "gzip" : "zlib") + " decompress", text: bytesToText(d) } : { name: label, binary: u8 }; });
    var t = bytesToText(u8);
    return Promise.resolve(printable(t) >= 0.95 ? { name: label + (/\x00/.test(t) ? "" : "") + (u8.length > 3 && u8[1] === 0 ? " (UTF-16, like PowerShell -EncodedCommand)" : ""), text: t } : { name: label, binary: u8 });
  }
  function entities(s) { return s.replace(/&#x([0-9a-f]+);/gi, function (m, h) { return String.fromCodePoint(parseInt(h, 16)); }).replace(/&#(\d+);/g, function (m, d) { return String.fromCodePoint(+d); }).replace(/&(amp|lt|gt|quot|apos|nbsp);/g, function (m, n) { return { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " }[n]; }); }
  function peel(s) { // one decoding step, promise of {name, text} | {name, binary} | null
    var t = s.trim(), c, m;
    if (/^[\w-]{8,}\.[\w-]{8,}\.[\w-]*$/.test(t)) {
      try { var h = JSON.parse(bytesToText(b64bytes(t.split(".")[0]))); if (h && h.alg) { var pl = JSON.stringify(JSON.parse(bytesToText(b64bytes(t.split(".")[1]))), null, 2); return Promise.resolve({ name: "JWT (signature not checked)", text: "HEADER\n" + JSON.stringify(h, null, 2) + "\n\nPAYLOAD\n" + pl, terminal: true }); } } catch (e) { }
    }
    if (/%[0-9a-f]{2}/i.test(t)) { try { c = decodeURIComponent(t.replace(/\+/g, " ")); if (c !== t) return Promise.resolve({ name: "URL (percent) decode", text: c }); } catch (e) { } }
    if (/&(#\d+|#x[0-9a-f]+|amp|lt|gt|quot|apos|nbsp);/i.test(t)) { c = entities(t); if (c !== t) return Promise.resolve({ name: "HTML entities", text: c }); }
    if (/\\x[0-9a-f]{2}|\\u[0-9a-f]{4}/i.test(t)) { c = t.replace(/\\x([0-9a-f]{2})/gi, function (m, h) { return String.fromCharCode(parseInt(h, 16)); }).replace(/\\u([0-9a-f]{4})/gi, function (m, h) { return String.fromCharCode(parseInt(h, 16)); }); if (c !== t) return Promise.resolve({ name: "Escape sequences (\\x and \\u)", text: c }); }
    if (/^String\.fromCharCode\(([\d\s,]+)\)$/.test(t)) { m = /\(([\d\s,]+)\)/.exec(t)[1].split(",").map(function (x) { return String.fromCharCode(+x); }).join(""); return Promise.resolve({ name: "fromCharCode", text: m }); }
    if (/^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i.test(t)) return Promise.resolve(null);
    var bn = t.replace(/\s+/g, "");
    if (/^[01]+$/.test(bn) && bn.length >= 16 && bn.length % 8 === 0) { var b = new Uint8Array(bn.length / 8); for (var j = 0; j < b.length; j++) b[j] = parseInt(bn.substr(j * 8, 8), 2); return fromBytes(b, "Binary"); }
    var hx = t.replace(/0x|[\s,:]|\\x/gi, "");
    if (/^[0-9a-f]+$/i.test(hx) && hx.length >= 8 && hx.length % 2 === 0 && !/^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/i.test(t)) {
      var u = new Uint8Array(hx.length / 2); for (var i = 0; i < u.length; i++) u[i] = parseInt(hx.substr(i * 2, 2), 16); return fromBytes(u, "Hex");
    }
    var bs = t.replace(/\s+/g, ""), wrapped = t.split(/\r?\n/).every(function (ln) { return !ln.trim() || /^\s*[A-Za-z0-9+\/=_-]+\s*$/.test(ln); });
    if (wrapped && /^[A-Za-z0-9+\/_-]{8,}={0,2}$/.test(bs) && bs.length % 4 !== 1 && (bs.length >= 16 || /[=+\/0-9]/.test(bs))) {
      try { return fromBytes(b64bytes(bs), "Base64").then(function (r) { return r.text !== undefined && r.text === t ? null : r; }); } catch (e) { return Promise.resolve(null); }
    }
    return Promise.resolve(null);
  }
  // Peels up to 8 layers. Returns { layers:[{name,text}], final, note }
  function decodeLayers(input) {
    var layers = [], cur = String(input);
    function step(n) {
      if (n > 8) return Promise.resolve();
      return peel(cur).then(function (r) {
        if (!r) return;
        if (r.binary) { layers.push({ name: r.name, binary: r.binary }); return; }
        if (r.text === cur) return;
        layers.push({ name: r.name, text: r.text }); cur = r.text;
        if (r.terminal) return;
        return step(n + 1);
      });
    }
    return step(1).then(function () {
      var last = layers[layers.length - 1], note = "";
      if (last && last.binary) {
        var e = entropy(last.binary); note = "This decodes to " + last.binary.length + " bytes of non text data (entropy " + e.toFixed(1) + " of 8). " + (e > 0.9 * Math.log2(Math.min(256, last.binary.length)) ? "That looks encrypted or compressed. Encryption cannot be undone without the key." : "It may be a program or other file, not text.");
      } else if (!layers.length) {
        var tt = input.trim();
        if (/^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$|^[0-9a-f]{128}$/i.test(tt)) note = "This looks like a hash. Hashes are one way and cannot be decoded; look it up instead.";
        else note = "No known encoding found (Base64, hex, URL, HTML, escapes, binary, gzip, JWT). If this is encrypted, it cannot be decrypted without the key. You can try ROT13 or reverse below.";
      }
      return { layers: layers, final: last && last.text !== undefined ? last.text : null, note: note };
    });
  }
  function rot13(s) { return s.replace(/[a-z]/gi, function (c) { var b = c <= "Z" ? 65 : 97; return String.fromCharCode((c.charCodeAt(0) - b + 13) % 26 + b); }); }

  var API = { checkAny: checkAny, checkCve: checkCve, checkEmail: checkEmail, hashInfo: hashInfo, extractIocs: extractIocs, defang: defang, refang: refang, decodeLayers: decodeLayers, rot13: rot13 };
  if (typeof module !== "undefined" && module.exports) module.exports = API; else G.KryptikExtras = API;
})(typeof self !== "undefined" ? self : globalThis);
