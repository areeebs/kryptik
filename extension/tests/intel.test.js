/* Run: node extension/tests/intel.test.js */
"use strict";
var assert = require("assert"), Q = require("../lib/queries.js"), X = require("../lib/context.js"), H = require("../lib/headers.js");
var fails = 0; function t(n, f) { try { f(); console.log("ok   " + n); } catch (e) { fails++; console.log("FAIL " + n + "\n     " + (e.stack || e)); } }

t("queries: all platforms for ip and domain, hash subset, injection refused", function () {
  Q.LANGS.forEach(function (l) { assert.ok(Q.query(l[0], "ip", "1.2.3.4").indexOf("1.2.3.4") > -1, l[0]); assert.ok(Q.query(l[0], "domain", "evil.example").indexOf("evil.example") > -1, l[0]); });
  assert.ok(/SHA256/.test(Q.query("kql-xdr", "hash", "a".repeat(64)))); assert.strictEqual(Q.query("forti", "hash", "a".repeat(64)), "");
  assert.strictEqual(Q.query("spl", "domain", 'x" | delete index=* "'), ""); assert.strictEqual(Q.query("spl", "ip", "1.1.1.1; drop"), "");
});
t("context: CVE to actors and techniques, news mentions, IOC and CIDR hits", function () {
  var D = { actors: [{ id: "G1", name: "Kimsuky", origin: "North Korea", cves: ["CVE-2020-0688"], techniques: ["T1003", "T1005"] }, { id: "G2", name: "Other", cves: [], techniques: ["T1"] }],
    news: [{ t: "Attackers abuse CVE-2020-0688", x: "", u: "https://n/1", d: "2026-12-01T00:00:00", s: "x" }, { t: "Unrelated CVE-2020-06881", x: "", u: "u", d: "d" }, { t: "Botnet at 8.8.4.4 seen", x: "", u: "https://n/2", d: "2026-12-02" }],
    iocs: [{ v: "8.8.4.4", t: "ip", s: 91, b: "critical", src: ["ipsum"], l: "2026-12-23", st: "active" }, { v: "9.9.0.0/16", t: "cidr", s: 90, b: "critical", src: ["spamhaus_drop"] }, { v: "http://bad.example/x", t: "url", s: 80, b: "high", src: ["openphish"] }] };
  var c = X.build({ type: "cve", id: "CVE-2020-0688", host: "CVE-2020-0688" }, D); assert.deepStrictEqual(c.actors.map(function (a) { return a.name; }), ["Kimsuky"]); assert.deepStrictEqual(c.techniques, ["T1003", "T1005"]); assert.strictEqual(c.news.length, 1);
  var i = X.build({ type: "ip", host: "8.8.4.4", ip: "8.8.4.4" }, D); assert.strictEqual(i.iocs[0].band, "critical"); assert.strictEqual(i.news.length, 1);
  assert.strictEqual(X.build({ type: "ip", host: "9.9.3.3", ip: "9.9.3.3" }, D).iocs[0].src[0], "spamhaus_drop");
  assert.strictEqual(X.build({ type: "url", host: "bad.example", url: "http://bad.example/x" }, D).iocs.length, 1);
  assert.strictEqual(X.build({ type: "ip", host: "1.1.1.1" }, {}).iocs.length, 0);
});
var HDR = ["Received: from mail.evil.example (mail.evil.example [203.0.113.9]) by mx.google.com with ESMTP; Tue, 22 Dec 2026 10:05:00 +0000",
  "Received: from localhost (10.0.0.5) by mail.evil.example with SMTP; Tue, 22 Dec 2026 08:00:00 +0000",
  "Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=evil.example; dkim=none; dmarc=fail header.from=paypal.com",
  'From: "support@paypal.com" <billing@evil.example>', "Reply-To: <help@other.test>", "Return-Path: <bounce@evil.example>", "Subject: Urgent",
  "Message-ID: <abc@evil.example>"].join("\r\n");
t("headers: hops, auth failures, mismatches", function () {
  var r = H.parse(HDR);
  assert.strictEqual(r.hops.length, 2); assert.strictEqual(r.hops[0].by, "mail.evil.example"); assert.strictEqual(r.hops[1].delay, 7500);
  assert.deepStrictEqual(r.ips, ["203.0.113.9"]); assert.strictEqual(r.auth.spf, "fail"); assert.strictEqual(r.auth.dmarc, "fail");
  var txt = r.signals.map(function (s) { return s.text; }).join("|");
  assert.ok(/SPF failed/.test(txt) && /DMARC failed/.test(txt) && /Reply-To goes to a different domain/.test(txt) && /display name shows an address/.test(txt), txt);
});
t("headers: not headers gives an error, folded lines work", function () {
  assert.ok(H.parse("hello world").error);
  var r = H.parse("Subject: a\r\n very long\r\nFrom: a@b.org\r\nAuthentication-Results: x;\r\n spf=pass; dkim=pass; dmarc=pass"); assert.strictEqual(r.subject, "a very long"); assert.strictEqual(r.auth.dkim, "pass"); assert.strictEqual(r.signals.length, 0);
});
console.log(fails ? fails + " failed" : "all passed"); process.exit(fails ? 1 : 0);
