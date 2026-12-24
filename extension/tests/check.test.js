/* Run: node extension/tests/check.test.js   Uses mocked network replies, so it needs no internet. */
"use strict";
var assert = require("assert");
var C = require("../lib/checker.js");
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
  await t("parseInput rejects junk and private addresses (nothing is sent for them)", function () {
    ["1.2.3", "evil.com\nsecond.com", "-bad.com", "10.0.0.1", "192.168.1.5", "127.0.0.1", "http://[::1]/x", "http://172.16.0.9/a", "1.1.1.1/24", "fe80::1", "100.64.0.1", "ftp://x.com", "localhost", "a b.com"].forEach(function (x) { assert.ok(C.parseInput(x).error, x); });
    assert.strictEqual(C.parseInput("[2001:db8::1]:443").type, "ip"); assert.strictEqual(C.parseInput("mailto:a@b.com").type, "email"); assert.strictEqual(C.parseInput("example.com:8080").host, "example.com");
    assert.strictEqual(C.parseInput("bücher.de").host, "xn--bcher-kva.de"); assert.strictEqual(C.parseInput("8.8.8.8").type, "ip"); assert.strictEqual(C.parseInput("http://1.2.3.4:8080/a").ip, "1.2.3.4");
  });
  await t("VPN, relay and cloud detection from ranges, Shodan tags and owner names", async function () {
    var N2 = { tor: [], aws: [], gcp: [], cf: [], icloud: ["17.1.0.0/16"], do: ["159.65.0.0/16"], fastly: [], oracle: [["130.35.0.0/16", "us-ashburn-1"]], updated: "x" };
    var base = function (ip, who, tags) { return mock({ "internetdb": { ports: [], vulns: [], tags: tags || [] }, "ipwho.is": { success: true, country: "US", connection: who || { org: "Some Net", isp: "Some Net" } }, "dns.google": { Status: 3 }, "netintel": N2 }); };
    var o = { now: NOW, netintelUrl: "https://x/netintel" };
    var a = await C.check("17.1.2.3", Object.assign({ fetch: base("17.1.2.3") }, o)); assert.ok(a.anon[0].sure && /iCloud/.test(a.anon[0].kind)); assert.ok(/Apple iCloud Private Relay/.test(a.network.usage));
    var b = await C.check("8.8.4.4", Object.assign({ fetch: base("8.8.4.4", null, ["vpn", "cloud"]) }, o)); assert.ok(b.anon.length === 1 && !b.anon[0].sure && /VPN/.test(b.anon[0].kind));
    var c = await C.check("8.8.4.5", Object.assign({ fetch: base("8.8.4.5", { org: "NordVPN S.A.", isp: "Nord Security" }) }, o)); assert.ok(c.anon.some(function (x) { return /nord/i.test(x.kind) && !x.sure; }));
    var d = await C.check("159.65.1.1", Object.assign({ fetch: base("159.65.1.1") }, o)); assert.deepStrictEqual(d.anon, []); assert.ok(d.ranges.indexOf("DigitalOcean") >= 0 && /Data center/.test(d.network.usage));
    var e = await C.check("130.35.9.9", Object.assign({ fetch: base("130.35.9.9") }, o)); assert.ok(e.ranges[0] === "Oracle Cloud us-ashburn-1");
  });
  await t("provider VPN server lists and Tor entry relays are named", async function () {
    var N3 = { tor: ["5.5.5.5"], torguard: ["6.6.6.0/24"], vpn: { nord: ["7.7.7.0/24"], mullvad: ["8.8.8.0/25"], proton: ["9.9.9.9/32"], surfshark: [], pia: ["4.4.4.4/32"] }, aws: [], gcp: [], cf: [], updated: "x" };
    var mk = function () { return mock({ "internetdb": { ports: [], vulns: [], tags: [] }, "ipwho.is": { success: true, connection: { org: "Hosting Co" } }, "dns.google": { Status: 3 }, "netintel": N3 }); };
    var o = { fetch: mk(), now: NOW, netintelUrl: "https://x/netintel" };
    var n = await C.check("7.7.7.20", o); assert.ok(n.anon.some(function (a) { return a.kind === "NordVPN server" && a.sure; }) && n.network.usage === "Commercial VPN server");
    var m = await C.check("8.8.8.100", o); assert.ok(m.anon.some(function (a) { return a.kind === "Mullvad VPN server"; }));
    var pr = await C.check("9.9.9.9", o); assert.ok(pr.anon.some(function (a) { return a.kind === "Proton VPN server"; }));
    var pi = await C.check("4.4.4.4", o); assert.ok(pi.anon.some(function (a) { return /Private Internet Access/.test(a.kind); }));
    var g = await C.check("6.6.6.6", o); assert.ok(g.anon.some(function (a) { return /Tor entry/.test(a.kind); }));
    var tx = await C.check("5.5.5.5", o); assert.ok(tx.anon.some(function (a) { return a.kind === "Tor exit node"; }));
    var dedupe = await C.check("7.7.7.21", Object.assign({}, o, { fetch: mock({ "internetdb": { ports: [], vulns: [], tags: ["vpn", "proxy"] }, "ipwho.is": { success: true }, "dns.google": { Status: 3 }, "netintel": N3 }) })); assert.strictEqual(dedupe.anon.length, 1, JSON.stringify(dedupe.anon));
    var none = await C.check("1.2.3.4", o); assert.deepStrictEqual(none.anon, []);
  });
  await t("URL result shows the domain only but keeps the full URL for feed matching", async function () {
    var L = { ip: {}, cidr: [], url: ["http://bad.example/login.php"], ipsum_level: {} };
    var r = await C.check("http://bad.example/login.php?x=1", { fetch: mock({ "dns.google": { Status: 3 }, "rdap.org": {} }), now: NOW, getLookup: function () { return L; } });
    assert.strictEqual(r.input, "bad.example"); assert.ok(/login\.php/.test(r.url)); assert.ok(!r.signals.some(function (s) { return /exact URL/.test(s.text); }) && r.signals.some(function (s) { return /host serves URLs/.test(s.text); }));
    var r2 = await C.check("http://bad.example/login.php", { fetch: mock({ "dns.google": { Status: 3 }, "rdap.org": {} }), now: NOW, getLookup: function () { return L; } });
    assert.ok(r2.signals.some(function (s) { return /exact URL/.test(s.text); }));
  });
  await t("certificate transparency summary", async function () {
    var get = function (u) { return Promise.resolve({ ok: true, status: 200, json: function () { return Promise.resolve([{ not_before: "2026-10-01T00:00:00Z", not_after: "2027-01-01T00:00:00Z", issuer: { friendly_name: "Let's Encrypt" }, dns_names: ["a.com", "*.a.com"] }, { not_before: "2025-01-01T00:00:00Z", not_after: "2025-04-01T00:00:00Z", issuer: { name: "Old CA" }, dns_names: ["a.com"] }]); } }); };
    var c = await C.certInfo(get, "a.com", NOW); assert.strictEqual(c.count, 2); assert.strictEqual(c.issuer, "Let's Encrypt"); assert.strictEqual(c.firstSeen, "2025-01-01"); assert.strictEqual(c.daysLeft, 8); assert.ok(c.wildcard);
    assert.strictEqual(await C.certInfo(function () { return Promise.reject(new Error("x")); }, "a.com", NOW), null);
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
    assert.strictEqual(r.verdict, "clean"); assert.strictEqual(r.risk, 0); assert.strictEqual(r.verdictLabel, "Low risk"); assert.deepStrictEqual(r.ports.map(function (p) { return p.port; }), [80, 443]);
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
  await t("threat feeds: OpenPhish URL, Feodo IP, DROP range, host match", async function () {
    var L = { ip: { feodo: ["5.6.7.8"], et_compromised: [], blocklist_de: [] }, cidr: ["9.9.0.0/16"], url: ["http://bad.example/login.php", "http://other.test/x"], ipsum_level: { "5.6.7.8": 4 } };
    var base = { "internetdb": { ports: [], vulns: [], tags: [] }, "ipwho.is": { success: true }, "dns.google/resolve?name=bad.example": { Status: 0, Answer: [{ type: 1, data: "1.1.1.1" }] }, "dns.google/resolve?name=1": { Status: 3 }, "rdap.org": { events: [{ eventAction: "registration", eventDate: "2020-01-01T00:00:00Z" }, { eventAction: "expiration", eventDate: "2027-01-01T00:00:00Z" }], nameservers: [{ ldhName: "NS1.X.COM" }], status: ["active"], entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Reg Inc"]]] }] }, "netintel": NI };
    var f = mock(base), opt = { fetch: f, now: NOW, netintelUrl: "https://x/netintel", getLookup: function () { return L; } };
    var a = await C.check("http://bad.example/login.php", opt);
    assert.ok(a.feeds.indexOf("OpenPhish") >= 0 && a.verdict === "malicious", JSON.stringify(a.signals));
    assert.strictEqual(a.whois.registrar, "Reg Inc"); assert.deepStrictEqual(a.whois.ns, ["ns1.x.com"]); assert.strictEqual(a.whois.expires, "2027-01-01");
    var b = await C.check("http://bad.example/other", opt); assert.ok(b.feeds.indexOf("OpenPhish (host)") >= 0);
    var c = await C.check("5.6.7.8", opt); assert.ok(c.feeds.indexOf("Feodo") >= 0 && c.feeds.some(function (x) { return /IPsum 4/.test(x); }) && c.verdict === "malicious");
    var d = await C.check("9.9.1.1", opt); assert.ok(d.feeds.indexOf("Spamhaus DROP") >= 0);
    var e = await C.check("8.8.4.4", opt); assert.strictEqual(e.feeds.length, 0); assert.ok(e.feedsChecked);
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
  console.log(fails ? fails + " failed" : "all passed"); process.exit(fails ? 1 : 0);
})();
