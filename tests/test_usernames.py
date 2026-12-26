import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import usernames  # noqa: E402


class Usernames(unittest.TestCase):
    def setUp(self):
        self.real = usernames._fetch
        self.codes = {}
        usernames._fetch = lambda url, timeout=12: self.codes.get(url.split("/")[2], (0, ""))

    def tearDown(self):
        usernames._fetch = self.real

    def site(self, host, **kw):
        d = {"name": host, "uri_check": f"https://{host}/u/{{account}}", "known": ["bob"], "cat": "social"}
        d.update(kw)
        return d

    def test_live_pages_are_kept(self):
        self.codes = {"ok.test": (200, "text/html")}
        self.assertEqual(usernames.check(self.site("ok.test"))["u"], "https://ok.test/u/{account}")

    def test_dead_pages_are_dropped(self):
        for code in (404, 410, 0, 500, 502):
            self.codes = {"gone.test": (code, "text/html")}
            self.assertIsNone(usernames.check(self.site("gone.test")), code)

    def test_sites_that_block_scripts_are_kept(self):
        for code in (403, 429, 999):
            self.codes = {"guard.test": (code, "text/html")}
            self.assertIsNotNone(usernames.check(self.site("guard.test")), code)

    def test_machine_replies_are_dropped_unless_pretty(self):
        self.codes = {"api.test": (200, "application/json")}
        self.assertIsNone(usernames.check(self.site("api.test")))
        self.assertIsNotNone(usernames.check(self.site("api.test", uri_pretty="https://api.test/people/{account}")))

    def test_needs_account_placeholder(self):
        self.codes = {"x.test": (200, "text/html")}
        self.assertIsNone(usernames.check({"name": "x", "uri_check": "https://x.test/fixed", "known": ["a"]}))

    def test_popular_sites_come_first_and_include_linkedin(self):
        self.codes = {"a.test": (200, "text/html")}
        out = usernames.build(lambda u: json.dumps({"sites": [self.site("a.test")]}))
        names = [s["n"] for s in out["sites"]]
        self.assertEqual(names[0], "LinkedIn")
        self.assertIn("a.test", names)
        self.assertTrue(all(s.get("p") for s in out["sites"][:len(usernames.POPULAR)]))


if __name__ == "__main__":
    unittest.main()
