import datetime as dt
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import build  # noqa: E402
import community  # noqa: E402
import enrich  # noqa: E402
import hunts  # noqa: E402
import news  # noqa: E402

TODAY = dt.date(2026, 12, 23)


class Scoring(unittest.TestCase):
    def test_noisy_or_grows_with_more_sources(self):
        self.assertLess(build.noisy_or([0.5]), build.noisy_or([0.5, 0.5]))
        self.assertAlmostEqual(build.noisy_or([0.5, 0.5]), 0.75)
        self.assertEqual(build.noisy_or([]), 0.0)

    def test_noisy_or_is_clamped(self):
        self.assertEqual(build.noisy_or([2.0]), 1.0)
        self.assertEqual(build.noisy_or([-1.0]), 0.0)

    def test_decay_halves_at_half_life(self):
        hl = build.HALF_LIFE_DAYS["ip"]
        self.assertAlmostEqual(build.decay(hl, "ip"), 0.5)
        self.assertEqual(build.decay(0, "ip"), 1.0)
        self.assertGreater(build.decay(3, "ip"), build.decay(10, "ip"))

    def test_bands(self):
        self.assertEqual(build.band(95), "critical")
        self.assertEqual(build.band(80), "high")
        self.assertEqual(build.band(60), "medium")
        self.assertEqual(build.band(10), "low")


class Parsers(unittest.TestCase):
    def test_ipsum_filters_low_levels(self):
        raw = b"# comment\n1.2.3.4\t8\n5.6.7.8\t1\nnot-an-ip\t9\n9.9.9.9\t4\n"
        rows = build.parse_ipsum(raw)
        self.assertEqual({r["value"] for r in rows}, {"1.2.3.4", "9.9.9.9"})
        strong = {r["value"]: r["strong"] for r in rows}
        self.assertTrue(strong["1.2.3.4"])
        self.assertFalse(strong["9.9.9.9"])

    def test_drop_parses_cidr_and_skips_comments(self):
        rows = build.parse_drop(b"; header\n1.10.16.0/20 ; SBL256894\nbad ; x\n")
        self.assertEqual([r["value"] for r in rows], ["1.10.16.0/20"])
        self.assertEqual(rows[0]["meta"]["sbl"], "SBL256894")

    def test_openphish_only_http(self):
        rows = build.parse_openphish(b"https://evil.example/a\nftp://nope\njunk\n")
        self.assertEqual(len(rows), 1)

    def test_feodo_offline_has_lower_confidence(self):
        raw = json.dumps([
            {"ip_address": "1.1.1.1", "status": "online", "last_online": "2026-12-22", "malware": "Emotet"},
            {"ip_address": "2.2.2.2", "status": "offline", "last_online": "2026-03-01", "malware": "QakBot"},
            {"ip_address": "bad", "status": "online"},
        ]).encode()
        rows = build.parse_feodo(raw)
        self.assertEqual(len(rows), 2)
        self.assertGreater(rows[0]["conf"], rows[1]["conf"])


class Aging(unittest.TestCase):
    def feeds(self, ip="8.8.4.4"):
        return {"feodo": [{"value": ip, "type": "ip", "conf": 1.0, "strong": True, "meta": {}}]}

    def test_fresh_indicator_is_active(self):
        out, hist = build.score_iocs(self.feeds(), {}, TODAY)
        self.assertEqual(out[0]["st"], "active")
        self.assertEqual(out[0]["s"], 95)
        self.assertIn("ip|8.8.4.4", hist)

    def test_dropped_indicator_decays_then_expires(self):
        _, hist = build.score_iocs(self.feeds(), {}, TODAY)
        later = TODAY + dt.timedelta(days=14)
        out, _ = build.score_iocs({"feodo": []}, hist, later)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["st"], "aging")
        self.assertAlmostEqual(out[0]["s"], 48, delta=1)
        expired, _ = build.score_iocs({"feodo": []}, hist, TODAY + dt.timedelta(days=60))
        self.assertEqual(expired, [])

    def test_weak_single_source_is_not_published(self):
        feeds = {"blocklist_de": [{"value": "7.7.7.7", "type": "ip", "conf": 1.0, "strong": False, "meta": {}}]}
        out, _ = build.score_iocs(feeds, {}, TODAY)
        self.assertEqual(out, [])

    def test_two_weak_sources_are_published(self):
        row = {"value": "7.7.7.7", "type": "ip", "conf": 1.0, "strong": False, "meta": {}}
        out, _ = build.score_iocs({"blocklist_de": [row], "et_compromised": [row]}, {}, TODAY)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["n"], 2)


class Text(unittest.TestCase):
    def test_clean_strips_citations_and_links(self):
        t = build.clean("Uses [PowerShell](https://x.y) (Citation: Foo 2020) well.", 200)
        self.assertEqual(t, "Uses PowerShell well.")

    def test_clean_truncates_on_word(self):
        t = build.clean("word " * 100, 30)
        self.assertTrue(t.endswith("…"))
        self.assertLessEqual(len(t), 31)


class HuntTemplates(unittest.TestCase):
    def test_ids_look_like_attack_ids(self):
        for tid in hunts.HUNTS:
            self.assertRegex(tid, r"^T\d{4}(\.\d{3})?$")

    def test_every_template_has_kql_and_metadata(self):
        for tid, h in hunts.HUNTS.items():
            self.assertTrue(h["kql"].strip(), tid)
            self.assertTrue(h["note"] and h["false_positives"], tid)
            self.assertEqual(h["kql"].count("("), h["kql"].count(")"), f"{tid} KQL parentheses")

    def test_yaral_rules_are_well_formed(self):
        names = set()
        for tid, h in hunts.HUNTS.items():
            y = h["yaral"]
            if not y:
                continue
            self.assertEqual(y.count("{"), y.count("}"), tid)
            self.assertIn("events:", y)
            self.assertIn("condition:", y)
            name = re.match(r"rule (\w+) \{", y).group(1)
            self.assertNotIn(name, names, f"duplicate rule name {name}")
            names.add(name)
            for rx in re.findall(r"= /(.+?)/ nocase", y):
                re.compile(rx)  # every regex must compile

    def test_tactics_are_known(self):
        known = set(build.TACTIC_ORDER) | {"stealth", "defense-impairment"}
        for tid, h in hunts.HUNTS.items():
            self.assertIn(h["tactic"], known, tid)


RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel>
<item><title>APT29 exploits CVE-2024-1234 in the wild</title><link>https://example.com/a</link>
<pubDate>Tue, 22 Dec 2026 10:00:00 GMT</pubDate><description>&lt;p&gt;Details &amp;amp; more&lt;/p&gt;</description></item>
<item><title>No link here</title></item></channel></rss>"""


class News(unittest.TestCase):
    def test_parse_rss(self):
        items = news.parse_feed(RSS)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["link"], "https://example.com/a")
        self.assertEqual(items[0]["date"].year, 2026)

    def test_entities_are_refused(self):
        evil = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><rss><channel/></rss>'
        with self.assertRaises(ValueError):
            news.parse_feed(evil)

    def test_html_page_is_refused(self):
        with self.assertRaises(ValueError):
            news.parse_feed(b"<!doctype html><html><body>nope</body></html>")

    def test_clean_text_strips_html(self):
        self.assertEqual(news.clean_text("<p>Hi &amp; bye</p>", 50), "Hi & bye")

    def test_actor_matcher_maps_aliases(self):
        rx, lookup = news.build_actor_matcher([{"id": "G1", "name": "APT29", "aliases": ["Cozy Bear"]}])
        self.assertEqual({lookup[m.lower()] for m in rx.findall("Cozy Bear and APT29 again")}, {"G1"})


SIGMA = """title: Suspicious thing
level: high
status: stable
tags:
    - attack.execution
    - attack.t1059.001
    - attack.T1059
logsource:
    product: windows
    category: process_creation
"""
SENT = """id: x
name: Rule one
severity: High
kind: Scheduled
relevantTechniques:
  - T1190
  - T1078.004
query: |
  Foo
"""


class Community(unittest.TestCase):
    def test_sigma_parse(self):
        r = community.parse_sigma(SIGMA, "rules/windows/x.yml")
        self.assertEqual(r["ids"], ["T1059", "T1059.001"])
        self.assertEqual(r["l"], "high")
        self.assertEqual(r["p"], "windows / process_creation")
        self.assertTrue(r["u"].startswith("https://github.com/SigmaHQ/sigma/blob/master/rules/"))

    def test_sigma_without_technique_is_skipped(self):
        self.assertIsNone(community.parse_sigma("title: x\ntags:\n  - attack.execution\n", "r.yml"))

    def test_sentinel_parse(self):
        r = community.parse_sentinel(SENT, "Solutions/A/Analytic Rules/r.yaml")
        self.assertEqual(r["ids"], ["T1078.004", "T1190"])
        self.assertIn("%20", r["u"])

    def test_index_sorts_by_severity(self):
        a = {"t": "low one", "l": "low", "p": "", "u": "u1", "ids": ["T1"]}
        b = {"t": "crit one", "l": "critical", "p": "", "u": "u2", "ids": ["T1"]}
        by, tot = community.index([a, b], [])
        self.assertEqual(by["T1"]["sigma"][0]["t"], "crit one")
        self.assertEqual(tot["sigma_rules"], 2)


class Enrich(unittest.TestCase):
    def test_actor_profile(self):
        inds, origin, motives = enrich.actor_profile(
            "A Russian group that targets government and financial institutions for espionage.")
        names = [i[0] for i in inds]
        self.assertIn("Government", names)
        self.assertIn("Financial services", names)
        self.assertEqual(origin, "Russia")
        self.assertIn("Espionage", motives)

    def test_cves_are_found_once(self):
        self.assertEqual(enrich.find_cves("cve-2021-1 CVE-2021-44228 and CVE-2021-44228"), ["CVE-2021-44228"])

    def test_classify_and_guidance(self):
        vt, tech = enrich.classify_vuln("Foo Remote Code Execution Vulnerability", "")
        self.assertEqual((vt, tech), ("Remote code execution", "T1190"))
        steps, hid = enrich.patch_guidance({"vendor": "Fortinet", "product": "FortiOS", "ransom": True,
                                            "due": "2026-01-01", "action": "Apply updates."}, vt, tech, {"T1190": {}})
        self.assertEqual(hid, "T1190")
        self.assertTrue(any("ransomware" in s for s in steps))
        self.assertTrue(any("internet facing" in s for s in steps))


if __name__ == "__main__":
    unittest.main()
