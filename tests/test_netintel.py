import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import netintel  # noqa: E402


class VpnLists(unittest.TestCase):
    def test_ipv4_columns_merge_and_skip_ipv6(self):
        text = "src_ip_entry,src_ip_exit,x\n1.2.3.4,1.2.3.5,a\n2a04:27c0::1,9.9.9.9,b\nnot-an-ip,1.2.3.6,c\n"
        got = netintel.ipv4_column_values(text, ["src_ip_entry", "src_ip_exit"])
        self.assertIn("9.9.9.9/32", got)
        self.assertIn("1.2.3.4/31", got)  # .4 and .5 merge
        self.assertIn("1.2.3.6/32", got)
        self.assertFalse(any(":" in g for g in got))

    def test_missing_column_gives_nothing(self):
        self.assertEqual(netintel.ipv4_column_values("a,b\n1.1.1.1,2\n", ["nope"]), [])

    def test_pia_server_list(self):
        text = '{"regions":[{"servers":{"ikev2":[{"ip":"5.5.5.5","cn":"x"}],"wg":[{"ip":"5.5.5.6"}]}}]}\n\nSIGNATURE-LINE'
        self.assertEqual(netintel.pia_servers(text), ["5.5.5.5/32", "5.5.5.6/32"])


if __name__ == "__main__":
    unittest.main()
