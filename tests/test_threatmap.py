import datetime as dt, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import threatmap as tm

SRC = {"bleeping": ("BleepingComputer", "News"), "cisa": ("CISA advisories", "Advisories"), "unit42": ("Unit 42", "Threat intel")}
def item(t, s="bleeping", co=("Japan",), x="", u="https://example.org/a"):
    return {"t": t, "u": u, "s": s, "d": "2026-12-26T10:00:00+00:00", "x": x, "co": list(co), "in": []}


class Classify(unittest.TestCase):
    def test_needs_link_country_and_incident(self):
        self.assertIsNone(tm.classify(item("KFC Japan data breach hits app users", u="javascript:alert(1)"), SRC))
        self.assertEqual(tm.classify(item("KFC data breach hits app users", co=()), SRC)["cc"], [])  # kept, listed as country not stated
        self.assertEqual(tm.classify(item("Hackers used agentic AI tools in a breach campaign", co=(), x="attackers used AI agents"), SRC)["cc"], [])
        self.assertIsNone(tm.classify(item("How to stop a ransomware attack: a guide"), SRC))
        self.assertIsNone(tm.classify(item("Microsoft patches CVE-2026-1234 in Edge"), SRC))
        self.assertTrue(tm.classify(item("KFC Japan data breach hits app users"), SRC))

    def test_labels_come_from_who_published(self):
        self.assertEqual(tm.classify(item("Advisory: ransomware hits hospitals", "cisa"), SRC)["st"][0], "ok")
        self.assertEqual(tm.classify(item("Gang claims breach of Japanese firm"), SRC)["st"][0], "cl")
        self.assertEqual(tm.classify(item("Casio confirms data breach"), SRC)["st"][0], "ok")
        self.assertEqual(tm.classify(item("Data breach hits retailer", "unit42"), SRC)["st"], ["rp", "Reported by a security firm"])
        self.assertEqual(tm.classify(item("Data breach hits retailer"), SRC)["st"], ["rp", "Reported by the press"])

    def test_kinds_and_ai(self):
        r = tm.classify(item("Third-party breach lets ransomware gang in", x="through a supplier"), SRC)
        self.assertIn("ransom", r["k"]); self.assertIn("supplier", r["k"]); self.assertFalse(r["ai"])
        r = tm.classify(item("Hackers used agentic AI tools in breach of a bank", x="the attacker used AI agents"), SRC)
        self.assertTrue(r["ai"]); self.assertIn("ai", r["k"])
        r = tm.classify(item("New AI-powered backup tool announced after breach"), SRC)
        self.assertFalse(r["ai"])  # AI is named but no attacker is said to use it


class Industry(unittest.TestCase):
    def test_names_and_codes(self):
        self.assertEqual(tm.infer_industry("Kern County Hospital Authority"), "Healthcare")
        self.assertEqual(tm.infer_industry("First National Bank of Omaha"), "Financial services")
        self.assertEqual(tm.infer_industry("Zzyx Holdings"), "Other")
        self.assertEqual(tm.sic_industry("6022"), "Financial services"); self.assertEqual(tm.sic_industry("3523"), "Manufacturing"); self.assertEqual(tm.sic_industry("8062"), "Healthcare")


class Origins(unittest.TestCase):
    def test_origin_read_from_description(self):
        o = tm.actor_origins([{"id": "G1", "name": "Kimsuky", "desc": "Kimsuky is a Democratic People's Republic of Korea (DPRK)-based cyber espionage group."},
                              {"id": "G2", "name": "FIN7", "desc": "FIN7 is a financially motivated threat group."}])
        self.assertEqual(o["G1"], ("Kimsuky", "KP")); self.assertEqual(o["G2"], ("FIN7", ""))

    def test_report_carries_actor_and_origin(self):
        it = item("Hackers breach a Japanese firm"); it["a"] = ["G1"]
        r = tm.classify(it, SRC, {"G1": ("Kimsuky", "KP")})
        self.assertEqual((r["act"], r["ao"]), (["Kimsuky"], "KP"))


class Dedupe(unittest.TestCase):
    def test_same_story_keeps_agency(self):
        a = {"id": "a", "t": "Redis confirms stolen credentials were used", "s": "News A", "by": "News", "st": ["ok", "x"], "d": "2026-12-01T00:00:00"}
        b = {"id": "b", "t": "Redis Confirms stolen credentials were used!", "s": "CISA", "by": "Governments", "st": ["ok", "x"], "d": "2026-12-02T00:00:00"}
        out = tm.dedupe({"a": a, "b": b})
        self.assertEqual(len(out), 1)
        self.assertEqual(list(out.values())[0]["s"], "CISA")
        self.assertEqual(list(out.values())[0]["al"], ["News A"])


class Geo(unittest.TestCase):
    def test_adjective_gives_country(self):
        self.assertEqual(tm.geo_extra("Indian bank hit by cyberattack"), ["IN"])
        self.assertEqual(tm.geo_extra("UK retailer confirms breach"), ["GB"])

    def test_two_countries_or_none_gives_nothing(self):
        self.assertEqual(tm.geo_extra("Chinese hackers target Indian bank"), [])
        self.assertEqual(tm.geo_extra("Hackers hit a bank"), [])

    def test_violence_is_not_cyber(self):
        item = {"t": "Two guards hacked to death in attack", "u": "https://x.example/a", "d": "2026-12-30T00:00:00", "s": "gn", "sn": "X", "g": "News"}
        self.assertIsNone(tm.classify(item, {}, {}))


class Filters(unittest.TestCase):
    def item(self, title, x=""):
        return {"t": title, "u": "https://x.example/a", "d": "2026-12-30T00:00:00", "s": "bn", "sn": "x.example", "g": "News", "x": x}

    def test_policy_and_advice_are_dropped(self):
        self.assertIsNone(tm.classify(self.item("Government reveals new cyber rules for banks after attack fears"), {}, {}))
        self.assertIsNone(tm.classify(self.item("How to protect your business from ransomware: 10 tips"), {}, {}))

    def test_real_incidents_kept_with_kinds(self):
        r = tm.classify(self.item("Bank of Valletta data breach hits customers"), {}, {})
        self.assertIsNotNone(r)
        self.assertIn("breach", r["k"])
        o = tm.classify(self.item("AWS outage takes down services across Europe"), {}, {})
        self.assertIn("outage", o["k"])

    def test_two_part_label(self):
        r = tm.classify(self.item("BOAD confirms ransomware attack", "LockBit claimed to have taken 257 GB. BOAD has not confirmed the claim."), {}, {})
        self.assertIn("claim is unverified", r["st"][1])

    def test_article_country_needs_a_clear_winner(self):
        self.assertEqual(tm.country_from_article("Sri Lanka's bank said. Across Sri Lanka many. Also India once."), "LK")
        self.assertEqual(tm.country_from_article("India and Pakistan and China were named once each."), "")


class History(unittest.TestCase):
    def test_old_reports_are_dropped_and_new_replace_same_id(self):
        now = dt.datetime(2026, 12, 27, tzinfo=dt.timezone.utc)
        old = {"a": {"id": "a", "d": "2024-01-01T00:00:00"}, "b": {"id": "b", "d": "2026-12-01T00:00:00", "t": "old"}}
        out = tm.merge_history(old, [{"id": "b", "d": "2026-12-02T00:00:00", "t": "new"}], now)
        self.assertNotIn("a", out); self.assertEqual(out["b"]["t"], "new")


class Ransom(unittest.TestCase):
    def test_counts_only_never_names(self):
        now = dt.datetime(2026, 12, 27, tzinfo=dt.timezone.utc)
        v = [{"post_title": "Secret Corp", "website": "secret.example", "description": "x", "country": "AU", "activity": "Healthcare", "group": "qilin", "discovered": "2026-12-26T10:00:00+00:00"},
             {"post_title": "Other", "country": "AU", "activity": "Not Found", "group_name": "akira", "discovered": "2026-11-20T10:00:00+00:00"}]
        d = tm.aggregate_ransom(v, now)
        self.assertEqual(d["c7"], {"AU": 1}); self.assertEqual(d["c30"], {"AU": 1}); self.assertEqual(d["c90"], {"AU": 2}); self.assertIn("Not stated", d["sec90"])
        blob = str(d)
        for banned in ("Secret", "secret.example", "post_title", "website", "description"):
            self.assertNotIn(banned, blob)
        self.assertEqual(sum(d["daily"]), 2)


class Official(unittest.TestCase):
    def test_california_rows(self):
        html = '<tr><td><a href="https://oag.ca.gov/ecrime/databreach/reports/sb24-1">Acme, Inc.</a></td><td><span>06/15/2026</span></td><td>12/21/2026</td></tr><tr><td>Header</td></tr>'
        r = tm.parse_ca_ag(html)
        self.assertEqual(len(r), 1); self.assertEqual(r[0]["d"], "2026-12-21T00:00:00"); self.assertEqual(r[0]["cc"], ["US"]); self.assertEqual(r[0]["st"][0], "ok")
        self.assertTrue(r[0]["u"].startswith("https://oag.ca.gov/"))


class Sec(unittest.TestCase):
    def test_only_item_105_and_link_to_filing(self):
        data = {"hits": {"hits": [
            {"_id": "0001104659-26-135257:agco-20261206x8k.htm", "_source": {"ciks": ["0000880266"], "display_names": ["AGCO CORP /DE  (AGCO)  (CIK 0000880266)"], "file_date": "2026-12-07", "form": "8-K", "adsh": "0001104659-26-135257", "items": ["1.05"]}},
            {"_id": "0001493152-26-057244:ex10-1.htm", "_source": {"ciks": ["0000064463"], "display_names": ["Soluna"], "file_date": "2026-12-17", "form": "8-K", "adsh": "0001493152-26-057244", "items": ["1.01", "9.01"]}}]}}
        r = tm.parse_sec(data)
        self.assertEqual(len(r), 1); self.assertTrue(r[0]["t"].startswith("Agco Corp /De filed"))
        self.assertEqual(r[0]["u"], "https://www.sec.gov/Archives/edgar/data/880266/000110465926135257/agco-20261206x8k.htm")

    def test_no_contact_means_skipped_not_called(self):
        import os; os.environ.pop("PROJECT_CONTACT_EMAIL", None)
        self.assertEqual(tm.sec_filings(dt.datetime(2026, 12, 27, tzinfo=dt.timezone.utc)), [])


if __name__ == "__main__":
    unittest.main()
