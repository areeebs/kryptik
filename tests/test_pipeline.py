import datetime as dt
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import build  # noqa: E402
import hunts  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()
