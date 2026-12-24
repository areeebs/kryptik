/* Run: node extension/tests/check.test.js   Uses mocked network replies, so it needs no internet. */
"use strict";
var assert = require("assert");
var C = require("../lib/checker.js"), U = require("../lib/usage.js");
var fails = 0;
function t(name, fn) { return Promise.resolve().then(fn).then(function () { console.log("ok   " + name); }, function (e) { fails++; console.log("FAIL " + name + "\n     " + (e && e.stack || e)); }); }

function mock(map) { // map: substring -> json | {status, body}
  return function (url) {
    var k = Object.keys(map).filter(function (x) { return url.indexOf(x) >= 0; }).sort(function (a, b) { return b.length - a.length; })[0];
    if (!k) return Promise.reject(new Error("no mock for " + url));
    var v = map[k], st = v && v.__status || 200, body = v && v.__status ? v.body : v;
    return Promise.resolve({ ok: st < 400, status: st, json: function () { return Promise.resolve(body); } });
  };
}
var NI = { tor: ["9.9.9.9"], aws: [["3.5.140.0/22", "ap-northeast-2"]], gcp: [], cf: ["173.245.48.0/20"], updated: "x" };
var NOW = Date.parse("2026-12-24T00:00:00Z");

(async function () {
  await t("parseInput handles ip, domain, url, defanged", function () {
    assert.deepStrictEqual([C.parseInput("8.8.8.8").type, C.parseInput("Example.COM").host, C.parseInput("hxxps://evil[.]com/a").type], ["ip", "example.com", "url"]);
    assert.strictEqual(C.parseInput("www.example.com").host, "example.com");
    assert.strictEqual(C.parseInput("2001:db8::1").type, "ip");
    assert.ok(C.parseInput("ftp://x.com").error); assert.ok(C.parseInput("not a thing").error); assert.ok(C.parseInput("999.1.1.1").error || C.parseInput("999.1.1.1").type !== "ip");
  });
  await t("inCidr", function () { assert.ok(C.inCidr("3.5.141.2", "3.5.140.0/22")); assert.ok(!C.inCidr("3.5.144.2", "3.5.140.0/22")); });
  await t("url heuristics flag phishing pattern as malicious", async function () {
    var f = mock({ "dns.google/resolve?name=a.b.c.d.login-verify.xn--abc.top": { Status: 3 }, "rdap.org": { events: [{ eventAction: "registration", eventDate: "2026-12-20T00:00:00Z" }] }, "netintel": NI });
    var r = await C.check("http://user@a.b.c.d.login-verify.xn--abc.top/verify", { fetch: f, now: NOW, netintelUrl: "https://x/netintel" });
    assert.strictEqual(r.verdict, "malicious"); assert.ok(r.signals.some(function (s) { return /@/.test(s.text); }));
    assert.ok(r.signals.some(function (s) { return /4 days ago/.test(s.text); }));
  });
  await t("clean IP, ports and blocklists, no signals", async function () {
    var f = mock({ "internetdb": { ports: [80, 443], vulns: [], tags: [] }, "ipwho.is": { success: true, country: "US", region: "CA", city: "LA", connection: { asn: 15169, org: "Google" } }, "dns.google": { Status: 3 }, "netintel": NI });
    var r = await C.check("8.8.8.8", { fetch: f, now: NOW, netintelUrl: "https://x/netintel" });
    assert.strictEqual(r.verdict, "clean"); assert.deepStrictEqual(r.ports.map(function (p) { return p.port; }), [80, 443]);
    assert.strictEqual(r.blocklists.checked, 5); assert.strictEqual(r.blocklists.listed.length, 0); assert.strictEqual(r.network.org, "Google");
  });
  await t("IP on two blocklists with risky port is malicious; refusal codes ignored", async function () {
    var f = function (url) {
      if (/\.bl\.spamcop|dronebl/.test(url)) return mock({ x: 0 })("x").then(function () { return null; }).catch(function () { return null; }) || 0;
      return null;
    };
    var calls = mock({ "internetdb": { ports: [3389], vulns: [], tags: [] }, "ipwho.is": { success: true }, "netintel": NI });
    var g = function (url) {
      if (url.indexOf("dns.google") > -1) {
        var ok = /spamcop|dronebl/.test(url), refused = /uceprotect/.test(url);
        return Promise.resolve({ ok: true, status: 200, json: function () { return Promise.resolve({ Status: 0, Answer: ok ? [{ type: 1, data: "127.0.0.2" }] : refused ? [{ type: 1, data: "127.255.255.254" }] : [] }); } });
      }
      return calls(url);
    };
    var r = await C.check("1.2.3.4", { fetch: g, now: NOW, netintelUrl: "https://x/netintel" });
    assert.deepStrictEqual(r.blocklists.listed.sort(), ["DroneBL", "SpamCop"]); assert.strictEqual(r.blocklists.refused, 1);
    assert.strictEqual(r.verdict, "malicious");
  });
  await t("source failures are reported, not hidden", async function () {
    var r = await C.check("example.com", { fetch: function () { return Promise.reject(new Error("offline")); }, now: NOW, netintelUrl: "https://x/n" });
    assert.ok(r.failed.length >= 2); assert.ok(/did not answer/.test(r.confidenceNote));
  });
  await t("Tor exit node is at least suspicious", async function () {
    var f = mock({ "internetdb": { ports: [], vulns: [], tags: [] }, "ipwho.is": { success: true }, "dns.google": { Status: 3 }, "netintel": NI });
    var r = await C.check("9.9.9.9", { fetch: f, now: NOW, netintelUrl: "https://x/netintel" });
    assert.notStrictEqual(r.verdict, "clean");
  });
  await t("no request ever goes to the checked target", async function () {
    var seen = []; var f = function (u) { seen.push(u); return Promise.reject(new Error("x")); };
    await C.check("https://target-site.example/path?q=1", { fetch: f, now: NOW, netintelUrl: "https://areeebs.github.io/kryptik/data/netintel.json" });
    var allowed = /^https:\/\/(dns\.google|internetdb\.shodan\.io|ipwho\.is|rdap\.org|areeebs\.github\.io)\//;
    assert.ok(seen.length && seen.every(function (u) { return allowed.test(u); }), seen.join("\n"));
    assert.ok(!seen.some(function (u) { return u.indexOf("/path") > -1; }), "path leaked");
  });
  await t("usage counter: limit, day rollover", async function () {
    var data = {}, store = { get: function (k) { var o = {}; o[k] = data[k]; return Promise.resolve(o); }, set: function (o) { Object.assign(data, o); return Promise.resolve(); } };
    var d1 = new Date(2026, 11, 24, 10), d2 = new Date(2026, 11, 25, 9);
    assert.ok((await U.consume(store, 2, d1)).ok); assert.ok((await U.consume(store, 2, d1)).ok);
    var third = await U.consume(store, 2, d1); assert.ok(!third.ok && third.blocked);
    assert.ok((await U.consume(store, 2, d2)).ok);
  });
  console.log(fails ? fails + " failed" : "all passed"); process.exit(fails ? 1 : 0);
})();
