import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import sigma  # noqa: E402

RULE = """title: Rejetto HTTP File Server RCE
id: a133193c-2daa-4a29-8022-018695fcf0ae
status: test
description: >
    Detects attempts to exploit
    a Rejetto HFS via CVE-2014-6287
references:
    - https://example.test/x
author: Nasreddine Bencherchali (Nextron Systems)
date: 2022-07-19
modified: 2026-12-18
tags:
    - attack.initial-access
    - attack.t1190
    - attack.t1505.003
    - cve.2014-6287
logsource:
    category: webserver
    product: windows
detection:
    selection:
        cs-uri-query|contains: 'x'
    condition: selection
level: high
"""


class SigmaParse(unittest.TestCase):
    def test_fields_and_tags(self):
        r = sigma.parse_rule(RULE)
        self.assertEqual(r["title"], "Rejetto HTTP File Server RCE")
        self.assertEqual(r["level"], "high")
        self.assertIn("attack.t1190", r["tags"])
        c = sigma.compact(r, "rules/x.yml")
        self.assertEqual(c["te"], ["T1190", "T1505.003"])
        self.assertEqual(c["cv"], ["CVE-2014-6287"])
        self.assertEqual(c["ls"], "windows/webserver")
        self.assertEqual(c["d"], "Detects attempts to exploit a Rejetto HFS via CVE-2014-6287")
        self.assertEqual(c["a"], "Nasreddine Bencherchali (Nextron Systems)")

    def test_rejects_non_rules(self):
        self.assertIsNone(sigma.parse_rule("foo: bar\n"))


if __name__ == "__main__":
    unittest.main()
