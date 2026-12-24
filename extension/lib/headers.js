/* Email header analyzer. Paste the raw headers; everything happens locally. */
(function (G) {
  "use strict";
  function unfold(text) { return String(text).replace(/\r\n/g, "\n").replace(/\n[ \t]+/g, " "); }
  function headerMap(text) {
    var map = {}, order = [];
    unfold(text).split("\n").forEach(function (ln) { var m = /^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$/.exec(ln); if (m) { var k = m[1].toLowerCase(); (map[k] = map[k] || []).push(m[2].trim()); order.push(k); } });
    return map;
  }
  function domainOf(addr) { var m = /@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/.exec(addr || ""); return m ? m[1].toLowerCase() : ""; }
  function addrOf(s) { var m = /<([^>]+)>/.exec(s || ""); return m ? m[1] : (s || "").trim(); }
  function isPrivate(ip) { return /^(10\.|127\.|192\.168\.|169\.254\.|0\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip) || /^(fe80|fc|fd|::1)/i.test(ip); }
  function ipsIn(s) { return (String(s).match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter(function (x) { return x.split(".").every(function (n) { return +n <= 255; }); }); }
  function parse(text) {
    var h = headerMap(text), out = { hops: [], auth: {}, signals: [], ips: [], from: "", subject: "" };
    if (!Object.keys(h).length) return { error: "No email headers found. Paste the full raw headers (in Gmail: Show original; in Outlook: Message properties)." };
    var first = function (k) { return (h[k] || [])[0] || ""; };
    out.from = first("from"); out.subject = first("subject"); out.returnPath = first("return-path"); out.replyTo = first("reply-to"); out.messageId = first("message-id"); out.date = first("date");
    // Received headers are newest first; show oldest first.
    (h["received"] || []).slice().reverse().forEach(function (r) {
      var semi = r.lastIndexOf(";"), when = semi > -1 ? Date.parse(r.slice(semi + 1).trim()) : NaN, body = semi > -1 ? r.slice(0, semi) : r;
      var from = /\bfrom\s+(\S+)/i.exec(body), by = /\bby\s+(\S+)/i.exec(body), ips = ipsIn(body).filter(function (x) { return !isPrivate(x); });
      out.hops.push({ from: from ? from[1] : "", by: by ? by[1] : "", ips: ips, time: isNaN(when) ? null : when });
      ips.forEach(function (x) { if (out.ips.indexOf(x) < 0) out.ips.push(x); });
    });
    out.hops.forEach(function (hop, i) { hop.delay = i > 0 && hop.time != null && out.hops[i - 1].time != null ? Math.round((hop.time - out.hops[i - 1].time) / 1000) : null; });
    var ar = (h["authentication-results"] || []).join(" ; ") + " ; " + (h["received-spf"] || []).join(" ; ");
    ["spf", "dkim", "dmarc"].forEach(function (k) { var m = new RegExp("\\b" + k + "=([a-z]+)", "i").exec(ar); if (!m && k === "spf") m = /^\s*(pass|fail|softfail|neutral|none)\b/i.exec((h["received-spf"] || [])[0] || ""); out.auth[k] = m ? m[1].toLowerCase() : "not found"; });
    var fd = domainOf(addrOf(out.from)), rp = domainOf(addrOf(out.returnPath)), rt = domainOf(out.replyTo), md = domainOf(out.messageId.replace(/[<>]/g, "@").replace("@@", "@"));
    out.fromDomain = fd;
    ["spf", "dkim", "dmarc"].forEach(function (k) {
      var v = out.auth[k];
      if (/fail|reject/.test(v)) out.signals.push({ sev: "high", text: k.toUpperCase() + " failed: the receiving server says this message did not pass the sender checks." });
      else if (v === "softfail" || v === "temperror" || v === "permerror") out.signals.push({ sev: "medium", text: k.toUpperCase() + " result is " + v + "." });
    });
    if (out.auth.spf === "not found" && out.auth.dkim === "not found" && out.auth.dmarc === "not found") out.signals.push({ sev: "low", text: "No SPF, DKIM or DMARC results in the headers. They may have been removed, or this message was not delivered through a checking server." });
    if (fd && rt && fd !== rt) out.signals.push({ sev: "medium", text: "Reply-To goes to a different domain (" + rt + ") than the sender (" + fd + "). Replies would not reach the sender." });
    if (fd && rp && fd !== rp && !(rp.endsWith("." + fd) || fd.endsWith("." + rp))) out.signals.push({ sev: "low", text: "The envelope sender (Return-Path " + rp + ") is a different domain from From (" + fd + "). Mailing services do this legitimately, so look at the SPF and DMARC results too." });
    var dn = /^"?([^"<]*)"?\s*</.exec(out.from); if (dn && /@/.test(dn[1]) && domainOf(dn[1]) && domainOf(dn[1]) !== fd) out.signals.push({ sev: "high", text: "The display name shows an address (" + dn[1].trim() + ") that differs from the real sender domain (" + fd + ")." });
    if (md && fd && md !== fd && !(md.endsWith("." + fd) || fd.endsWith("." + md))) out.signals.push({ sev: "low", text: "Message-ID domain (" + md + ") differs from the From domain." });
    var big = out.hops.filter(function (x) { return x.delay != null && x.delay > 3600; }).length; if (big) out.signals.push({ sev: "low", text: big + " hop" + (big === 1 ? "" : "s") + " took over an hour." });
    return out;
  }
  var API = { parse: parse };
  if (typeof module !== "undefined" && module.exports) module.exports = API; else G.KryptikHeaders = API;
})(typeof self !== "undefined" ? self : globalThis);
