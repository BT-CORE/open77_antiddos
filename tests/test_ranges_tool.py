import ipaddress
import io
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import _path  # noqa: F401
from update_ip_ranges import fetch, parse_delegated  # noqa: E402

SAMPLE = """\
2|apnic|20261206|90000|19830613|20261205|+1000
apnic|*|ipv4|*|3|summary
# a comment
apnic|RU|ipv4|5.2.0.0|65536|20120101|allocated
apnic|ru|ipv4|5.3.0.0|65536|20120101|assigned
apnic|ru|ipv4|9.9.9.0|256|20120101|reserved
apnic|CN|ipv4|1.0.1.0|768|20110414|allocated
apnic|CN|ipv6|2400:3200::|32|20110414|allocated
apnic|FR|ipv4|2.0.0.0|1024|20100712|allocated
apnic|ru|ipv4|not-an-ip|256|20120101|allocated
"""


class ParseDelegatedTest(unittest.TestCase):
    def setUp(self):
        self.found = parse_delegated(SAMPLE.splitlines(), {"ru", "cn"})

    def test_keeps_only_allocated_blocks_of_wanted_countries(self):
        self.assertEqual(sorted(str(n) for n in self.found["ru"]["ipv4"]), ["5.2.0.0/16", "5.3.0.0/16"])
        self.assertNotIn("fr", self.found)

    def test_block_sizes_that_are_not_a_power_of_two_become_several_ranges(self):
        self.assertEqual(sorted(str(n) for n in self.found["cn"]["ipv4"]), ["1.0.1.0/24", "1.0.2.0/23"])

    def test_ipv6_and_adjacent_blocks_merge(self):
        self.assertEqual([str(n) for n in self.found["cn"]["ipv6"]], ["2400:3200::/32"])
        merged = list(ipaddress.collapse_addresses(self.found["ru"]["ipv4"]))
        self.assertEqual([str(n) for n in merged], ["5.2.0.0/15"])

    def test_malformed_and_reserved_records_are_skipped(self):
        everything = {str(n) for n in self.found["ru"]["ipv4"]}
        self.assertNotIn("9.9.9.0/24", everything)

    def test_untrusted_delegation_cannot_introduce_a_private_or_global_range(self):
        records = ["apnic|RU|ipv4|0.0.0.0|4294967296|20100101|allocated",
                   "apnic|RU|ipv4|10.0.0.0|65536|20100101|allocated",
                   "apnic|RU|ipv6|::|0|20100101|allocated"]
        self.assertEqual(parse_delegated(records, {"ru"}), {"ru": {"ipv4": [], "ipv6": []}})


class DownloadTest(unittest.TestCase):
    def test_download_rejects_an_oversize_line(self):
        with mock.patch("update_ip_ranges.urllib.request.build_opener") as opener:
            opener.return_value.open.return_value = io.BytesIO(b"x" * 4097)
            with self.assertRaisesRegex(ValueError, "line exceeds"):
                list(fetch("https://example.test/delegated"))

    def test_download_rejects_cleartext_before_connecting(self):
        with mock.patch("update_ip_ranges.urllib.request.build_opener") as opener:
            with self.assertRaisesRegex(ValueError, "HTTPS"):
                list(fetch("http://example.test/delegated"))
        opener.assert_not_called()


if __name__ == "__main__":
    unittest.main()
