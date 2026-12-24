import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import breaches  # noqa: E402

ACTORS = [{"id": "G1057", "name": "ShinyHunters", "aliases": [], "techniques": []}]


def raw(name, desc, **kw):
    d = {"Name": name, "Title": name, "Domain": kw.pop("Domain", name.lower() + ".com"), "BreachDate": "2026-05-01", "AddedDate": "2026-05-04T00:00:00Z",
         "PwnCount": 1000, "Description": desc, "DataClasses": ["Email addresses"], "IsVerified": True}
    d.update(kw)
    return d


class Breach(unittest.TestCase):
    def one(self, desc, **kw):
        return breaches.build_one(raw("Acme", desc, **kw), ACTORS, [], set())

    def test_actor_method_and_status(self):
        r = self.one('In May 2026, Acme was targeted in a ShinyHunters "pay or leak" extortion campaign. Acme confirmed the incident and advised customers to reset passwords.')
        self.assertEqual(r["ac"][0]["id"], "G1057")
        self.assertEqual(r["m"][0]["t"], "extortion")
        self.assertEqual(r["st"], "confirmed")
        self.assertTrue(any("reset passwords" in s for s in r["resp"]))

    def test_claim_is_not_confirmation(self):
        r = self.one("Hackers claimed to have obtained data from Acme and posted it to a forum.")
        self.assertEqual(r["st"], "claimed")
        self.assertEqual(r["ac"], [])
        self.assertEqual(r["m"], [])  # no method stated, none invented

    def test_country_and_html_stripped(self):
        r = self.one('The Australian retailer <a href="https://example.test/x">Acme</a> had data exposed.<script>alert(1)</script>', Domain="acme.com.au")
        self.assertEqual(r["co"], "Australia")
        self.assertNotIn("<script", r["txt"])
        self.assertEqual(r["src"], ["https://example.test/x"])

    def test_fabricated_skipped(self):
        self.assertIsNone(self.one("x", IsFabricated=True))

    def test_unnamed_group_word_not_taken(self):
        r = self.one("Acme was hit as part of a broader hacking campaign.")
        self.assertEqual(r["ac"], [])


if __name__ == "__main__":
    unittest.main()
