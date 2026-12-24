/* Run: node extension/tests/extras.test.js */
"use strict";
var assert = require("assert"), X = require("../lib/extras.js");
var fails = 0;
function t(name, fn) { return Promise.resolve().then(fn).then(function () { console.log("ok   " + name); }, function (e) { fails++; console.log("FAIL " + name + "\n     " + (e && e.stack || e)); }); }
function mock(map) { return function (url) { var k = Object.keys(map).filter(function (x) { return url.indexOf(x) >= 0; }).sort(function (a, b) { return b.length - a.length; })[0]; if (!k) return Promise.reject(new Error("no mock " + url)); var v = map[k]; return Promise.resolve({ ok: true, status: 200, json: function () { return Promise.resolve(v); } }); }; }
var b64 = function (s) { return Buffer.from(s).toString("base64"); };

(async function () {
  await t("decode: base64, nested, hex, url, binary", async function () {
    var r = await X.decodeLayers(b64("hello world, this is a test"));
    assert.strictEqual(r.final, "hello world, this is a test");
    var n = await X.decodeLayers(b64(encodeURIComponent("http://evil.com/a b")));
    assert.strictEqual(n.final, "http://evil.com/a b"); assert.strictEqual(n.layers.length, 2);
    assert.strictEqual((await X.decodeLayers("68 65 6c 6c 6f 20 77 6f 72 6c 64")).final, "hello world");
    assert.strictEqual((await X.decodeLayers("%68%74%74%70%3A%2F%2Fa.com")).final, "http://a.com");
    assert.strictEqual((await X.decodeLayers("01001000 01101001 00100001 00100001")).final, "Hi!!");
  });
  await t("decode: PowerShell UTF-16 base64 and gzip base64", async function () {
    var ps = Buffer.from("Write-Host 'hi there'", "utf16le").toString("base64");
    var r = await X.decodeLayers(ps); assert.strictEqual(r.final, "Write-Host 'hi there'"); assert.ok(/UTF-16/.test(r.layers[0].name));
    var gz = require("zlib").gzipSync("secret payload, compressed text").toString("base64");
    assert.strictEqual((await X.decodeLayers(gz)).final, "secret payload, compressed text");
  });
  await t("decode: JWT, plain words untouched, hash and encrypted blobs explained", async function () {
    var jwt = b64('{"alg":"HS256"}').replace(/=/g, "") + "." + b64('{"sub":"1"}').replace(/=/g, "") + ".sig";
    var r = await X.decodeLayers(jwt); assert.ok(/PAYLOAD/.test(r.final));
    var w = await X.decodeLayers("password"); assert.strictEqual(w.layers.length, 0);
    assert.strictEqual((await X.decodeLayers("hello there general kenobi")).layers.length, 0);
    assert.strictEqual((await X.decodeLayers(b64("line wrapped base64 text here ok").replace(/(.{12})/g, "$1\n"))).final, "line wrapped base64 text here ok");
    assert.ok(/hash/.test((await X.decodeLayers("d41d8cd98f00b204e9800998ecf8427e")).note));
    var rnd = require("crypto").randomBytes(64).toString("base64"); var e = await X.decodeLayers(rnd);
    assert.ok(/non text/.test(e.note) && /encrypted/.test(e.note), e.note);
  });
  await t("defang and refang", function () {
    var d = X.defang("Visit http://evil.com/a?x=1 and mail bob@evil.com or 1.2.3.4 and example.org, file run.exe");
    assert.ok(/hxxp:\/\/evil\[\.\]com\/a\?x=1/.test(d) && /bob\[@\]evil\[\.\]com/.test(d) && /1\[\.\]2\[\.\]3\[\.\]4/.test(d) && /example\[\.\]org/.test(d) && /run\.exe/.test(d), d);
    assert.ok(/http:\/\/evil\.com\/a\?x=1/.test(X.refang(d)) && /bob@evil\.com/.test(X.refang(d)));
    assert.strictEqual(X.defang(X.defang("a.com")), "a[.]com");
  });
  await t("extract IOCs without double counting", function () {
    var r = X.extractIocs("Beacon to hxxp://bad[.]example/x.php from 8.8.4.4 and 10.0.0.5, mail a@b.org, CVE-2021-44228, host cdn.test.io, loader.dll, hash d41d8cd98f00b204e9800998ecf8427e");
    var by = {}; r.items.forEach(function (i) { (by[i.type] = by[i.type] || []).push(i.value); });
    assert.deepStrictEqual(by.url, ["http://bad.example/x.php"]); assert.deepStrictEqual(by.ip, ["8.8.4.4"]); assert.strictEqual(r.skippedPrivate, 1);
    assert.deepStrictEqual(by.email, ["a@b.org"]); assert.deepStrictEqual(by.cve, ["CVE-2021-44228"]); assert.deepStrictEqual(by.domain, ["cdn.test.io"]); assert.strictEqual(by.hash.length, 1);
  });
  await t("CVE check combines NVD, EPSS and KEV", async function () {
    var f = mock({ "nvd.nist.gov": { vulnerabilities: [{ cve: { descriptions: [{ lang: "en", value: "Log4j RCE" }], published: "2021-12-10T10:15:00", lastModified: "2025-01-01T00:00:00", metrics: { cvssMetricV31: [{ cvssData: { baseScore: 10, baseSeverity: "CRITICAL", vectorString: "CVSS:3.1/x" } }] }, weaknesses: [{ description: [{ value: "CWE-502" }] }] } }] }, "first.org": { data: [{ epss: "0.97", percentile: "0.999" }] }, "kev.json": [{ id: "CVE-2021-44228", added: "2021-12-10", ransom: true, name: "Log4j" }] });
    var r = await X.checkAny("cve-2021-44228", { fetch: f, kevUrl: "https://x/kev.json" });
    assert.strictEqual(r.cvss.score, 10); assert.strictEqual(r.cvss.severity, "critical"); assert.strictEqual(r.kev.ransom, true); assert.strictEqual(r.epss.prob, 0.97); assert.strictEqual(r.cwe, "CWE-502"); assert.ok(r.found);
    var none = await X.checkAny("CVE-2099-0001", { fetch: function () { return Promise.reject(new Error("x")); }, kevUrl: "https://x/kev.json" });
    assert.ok(!none.found && none.failed.length === 3);
  });
  await t("email check adds SPF, DMARC and MX facts", async function () {
    var dns = function (url) { var q = decodeURIComponent(url.split("name=")[1].split("&")[0]), ty = url.split("type=")[1]; var a = [];
      if (ty === "MX" && q === "evil.example") a = [{ type: 15, data: "10 mx.evil.example." }];
      if (ty === "TXT" && q === "evil.example") a = [{ type: 16, data: "\"v=spf1 +all\"" }];
      return Promise.resolve({ ok: true, status: 200, json: function () { return Promise.resolve({ Status: 0, Answer: a }); } }); };
    var f = function (url) { if (url.indexOf("dns.google") > -1) return dns(url); if (url.indexOf("rdap.org") > -1) return Promise.resolve({ ok: true, status: 200, json: function () { return Promise.resolve({ events: [{ eventAction: "registration", eventDate: "2026-12-20T00:00:00Z" }] }); } }); return Promise.reject(new Error("skip")); };
    var r = await X.checkAny("Boss@Evil.example", { fetch: f, now: Date.parse("2026-12-24T00:00:00Z") });
    assert.strictEqual(r.type, "email"); assert.strictEqual(r.mail.spf, "allows anyone (+all)"); assert.strictEqual(r.mail.dmarc, "none"); assert.deepStrictEqual(r.mail.mx, ["mx.evil.example"]);
    assert.ok(r.signals.some(function (s) { return /SPF record allows any/.test(s.text); }) && r.signals.some(function (s) { return /4 days/.test(s.text); }));
    assert.ok(r.verdict !== "clean");
  });
  await t("hash gives links only, no verdict", async function () {
    var r = await X.checkAny("D41D8CD98F00B204E9800998ECF8427E", {}); assert.strictEqual(r.algo, "MD5"); assert.ok(r.links.length === 3 && r.verdict === undefined);
  });
  console.log(fails ? fails + " failed" : "all passed"); process.exit(fails ? 1 : 0);
})();
