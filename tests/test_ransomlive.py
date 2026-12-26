import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import ransomlive


class Ransom(unittest.TestCase):
    def test_keeps_totals_and_no_victim_fields(self):
        summary = {"stats": {"victims": 10, "groups": 3}, "last_update": "2026-12-26T18:44:19+00:00",
                   "months": [{"month": "2026-11", "count": 4}, {"month": "2026-12", "count": 6}],
                   "groups": [{"name": "qilin", "count": 5}], "sectors": [{"name": "Healthcare", "count": 2}],
                   "countries": [{"name": "US", "count": 7}]}
        groups = {"groups": [{"group": "Qilin", "altname": None, "victims": 5}, {"group": "empty", "victims": 0}, {"group": "akira", "victims": 9}]}
        d = ransomlive.tidy(summary, groups, "2026-12-27T00:00:00+00:00")
        self.assertEqual(d["victims"], 10)
        self.assertEqual(d["months"][1], {"month": "2026-12", "count": 6})
        self.assertEqual(d["by_group"], {"akira": 9, "qilin": 5})
        self.assertEqual(d["source"], "Ransomware.live")
        blob = str(d)
        for banned in ("website", "description", "post_url", "screenshot"):
            self.assertNotIn(banned, blob)

    def test_no_key_means_nothing_written(self):
        import os, tempfile
        os.environ.pop("RANSOMWARE_LIVE_API_KEY", None)
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(ransomlive.run(Path(t)), {})
            f = Path(t) / "docs" / "data" / "ransomware.json"
            self.assertTrue(f.exists())
            self.assertEqual(__import__("json").loads(f.read_text())["months"], [])


if __name__ == "__main__":
    unittest.main()
