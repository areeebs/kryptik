import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import vulninfo


class Vuln(unittest.TestCase):
    def test_nvd_prefers_newest_score_and_skips_placeholder_weaknesses(self):
        j = {"vulnerabilities": [{"cve": {
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N"}}],
                        "cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 7.5}, "baseSeverity": "HIGH"}]},
            "weaknesses": [{"description": [{"value": "CWE-502"}, {"value": "NVD-CWE-Other"}]}, {"description": [{"value": "CWE-502"}]}]}}]}
        d = vulninfo.parse_nvd(j)
        self.assertEqual(d["cvss"]["s"], 9.8)
        self.assertEqual(d["cvss"]["v"], "3.1")
        self.assertEqual(d["cwe"], ["CWE-502"])

    def test_nvd_empty_is_safe(self):
        self.assertEqual(vulninfo.parse_nvd({}), {})
        self.assertEqual(vulninfo.parse_nvd({"vulnerabilities": [{"cve": {}}]}), {})

    def test_github_packages_and_fixed_versions(self):
        rows = [{"ghsa_id": "GHSA-xxxx", "vulnerabilities": [{"package": {"ecosystem": "maven", "name": "a:b"}, "vulnerable_version_range": "< 2.15.0", "first_patched_version": "2.15.0"},
                                                          {"package": None}]}]
        d = vulninfo.parse_gh(rows)
        self.assertEqual(d["gh"], "GHSA-xxxx")
        self.assertEqual(d["pk"], [{"e": "maven", "n": "a:b", "r": "< 2.15.0", "f": "2.15.0"}])
        self.assertEqual(vulninfo.parse_gh([]), {})


if __name__ == "__main__":
    unittest.main()
