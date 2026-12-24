import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import rulelib  # noqa: E402

ACTORS = [{"id": "G0016", "name": "APT29", "aliases": ["Cozy Bear"], "software": [{"id": "S0002", "name": "Mimikatz", "type": "tool"},
          {"id": "S0039", "name": "Net", "type": "tool"}]}]


def rec(title, desc="", tags=()):
    return {"t": title, "d": desc, "l": "high", "g": "Sigma", "a": "x", "m": "2026-01-02", "pf": "Windows", "ca": "Other", "pr": "",
            "te": [], "cv": [], "u": "https://example.test/r", "_tags": list(tags), "_text": title + " " + desc}


class Lib(unittest.TestCase):
    def test_block_text(self):
        t = "name: x\ndescription: |\n  First line\n  second line\nseverity: high\n"
        self.assertEqual(rulelib.block(t, "description"), "First line second line")
        self.assertEqual(rulelib.block("description: 'one line'\n", "description"), "one line")

    def test_malware_and_actor_matching(self):
        out = rulelib.build({"Sigma": [rec("HackTool - mimikatz run", "seen with Cozy Bear"), rec("Net user added"), rec("Tagged", "", ["attack.s0002", "attack.g0016"])]}, ACTORS, "now")
        by = {r["t"]: r for r in out["rules"]}
        self.assertEqual(by["HackTool - mimikatz run"]["mw"], ["Mimikatz"])
        self.assertEqual(by["HackTool - mimikatz run"]["ac"], ["APT29"])  # matched through the alias Cozy Bear
        self.assertEqual(by["Net user added"]["mw"], [])  # common built in command names are not tagged
        self.assertEqual(by["Tagged"]["mw"], ["Mimikatz"])
        self.assertEqual(by["Tagged"]["ac"], ["APT29"])

    def test_pretty_and_day(self):
        self.assertEqual(rulelib.pretty("process_creation"), "Process Creation")
        self.assertEqual(rulelib.pretty("InitialAccess"), "Initial Access")
        self.assertEqual(rulelib.day("2024/03/05"), "2024-03-05")


if __name__ == "__main__":
    unittest.main()


class Comments(unittest.TestCase):
    def test_comment_after_level_is_dropped(self):
        import community
        import sigma
        self.assertEqual(sigma._scalar("low # Can be increased after tuning"), "low")
        self.assertEqual(sigma._scalar("'keep # this'"), "keep # this")
        self.assertEqual(community.scalar("level: medium # reduce later\n", "level"), "medium")
