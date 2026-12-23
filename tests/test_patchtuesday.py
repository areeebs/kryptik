import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import digest  # noqa: E402
import patchtuesday  # noqa: E402


def vuln(cve, exploited, disclosed, sev, fix):
    status = f"Publicly Disclosed:{'Yes' if disclosed else 'No'};Exploited:{'Yes' if exploited else 'No'}"
    return {"CVE": cve, "Title": {"Value": "t " + cve}, "Threats": [
        {"Type": 1, "Description": {"Value": status}}, {"Type": 3, "Description": {"Value": sev}}, {"Type": 0, "Description": {"Value": "Remote Code Execution"}}],
        "Remediations": [{"Type": 2}] if fix else [{"Type": 3}], "CVSSScoreSets": [{"BaseScore": 8.8}]}


class PatchTuesday(unittest.TestCase):
    def test_parse_flags_exploited_and_missing_fix(self):
        doc = {"Vulnerability": [vuln("CVE-1", True, False, "Critical", False), vuln("CVE-2", False, True, "Important", True), vuln("CVE-3", False, False, "Moderate", True)]}
        r = patchtuesday.parse(doc, {"CVE-1": {"steps": ["a"]}})
        self.assertEqual([x["id"] for x in r["exploited"]], ["CVE-1"])
        self.assertFalse(r["exploited"][0]["fix"])
        self.assertTrue(r["exploited"][0]["kev"])
        self.assertEqual([x["id"] for x in r["disclosed"]], ["CVE-2"])
        self.assertEqual(r["critical"], 1)
        self.assertEqual(r["total"], 3)

    def test_email_marks_no_fix_and_escapes(self):
        d = {"title": "Dec", "date": "2026-12-08", "critical": 1, "url": "https://x", "disclosed": [],
             "exploited": [{"id": "CVE-1", "title": "<b>x</b>", "severity": "Critical", "impact": "RCE", "cvss": 9, "fix": False, "kev": False, "mitigation": "", "steps": [], "url": "https://m/CVE-1"}]}
        html = patchtuesday.email_html(d)
        self.assertIn("No fix listed", html)
        self.assertNotIn("<b>x</b>", html)


class Digest(unittest.TestCase):
    def test_brief_has_no_indicators_and_links_stories(self):
        news = [{"id": "1", "s": "thn", "t": "Story", "u": "https://e.com/a", "d": "2026-12-23T10:00:00+00:00", "x": "text", "co": [], "in": []}]
        names, stories, fresh = digest.pick(news, [], [{"id": "thn", "name": "The Hacker News"}], __import__("datetime").datetime(2026, 12, 23, 12, tzinfo=__import__("datetime").timezone.utc))
        html = digest.build_html(names, stories, fresh, (1, 0), __import__("datetime").datetime(2026, 12, 23, tzinfo=__import__("datetime").timezone.utc))
        self.assertIn("https://e.com/a", html)
        self.assertNotIn("indicator", html.lower())


if __name__ == "__main__":
    unittest.main()
