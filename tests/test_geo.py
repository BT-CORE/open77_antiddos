import json
import os
import tempfile
import unittest
from unittest import mock

import _path  # noqa: F401
from banbook import BanBook
from config import ConfigError, parse_config
from firewall_linux import LinuxFirewall
from firewall_windows import WindowsFirewall
from geofilter import CountryFilter, GeoFilterError
from guard import Guard
from net_linux import TcpRow
from targets import target_contains, target_version
from test_core import FakeFirewall


def write_country(directory, code, ipv4=(), ipv6=(), country=None):
    path = os.path.join(directory, f"{code}.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"country": country or code.upper(), "ipv4": list(ipv4), "ipv6": list(ipv6)}, handle)


class CountryFilterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        write_country(self.tmp.name, "ru", ["5.3.0.0/16", "31.13.64.0/18"], ["2a00:1000::/32"])
        write_country(self.tmp.name, "cn", ["1.0.1.0/24"])
        self.geo = CountryFilter.load(self.tmp.name, ["ru", "cn"])

    def test_returns_the_matching_range_and_country(self):
        match = self.geo.lookup("5.3.77.1")
        self.assertEqual((match.country, str(match.network)), ("ru", "5.3.0.0/16"))
        self.assertEqual(self.geo.lookup("1.0.1.200").country, "cn")

    def test_range_boundaries(self):
        self.assertEqual(self.geo.lookup("5.3.0.0").country, "ru")
        self.assertEqual(self.geo.lookup("5.3.255.255").country, "ru")
        self.assertIsNone(self.geo.lookup("5.4.0.0"))
        self.assertIsNone(self.geo.lookup("5.2.255.255"))

    def test_ipv6_and_ipv4_mapped(self):
        self.assertEqual(str(self.geo.lookup("2a00:1000:abcd::1").network), "2a00:1000::/32")
        self.assertIsNone(self.geo.lookup("2a00:2000::1"))
        self.assertEqual(self.geo.lookup("::ffff:5.3.1.1").country, "ru")

    def test_only_requested_countries_are_loaded(self):
        only_ru = CountryFilter.load(self.tmp.name, ["ru"])
        self.assertIsNone(only_ru.lookup("1.0.1.5"))

    def test_empty_filter_and_garbage_input(self):
        empty = CountryFilter.load(self.tmp.name, [])
        self.assertFalse(empty)
        self.assertIsNone(empty.lookup("5.3.1.1"))
        self.assertIsNone(self.geo.lookup("not-an-ip"))

    def test_missing_file_names_the_country(self):
        with self.assertRaises(GeoFilterError) as caught:
            CountryFilter.load(self.tmp.name, ["xx"])
        self.assertIn("xx", str(caught.exception))

    def test_invalid_range_and_wrong_country_are_refused(self):
        write_country(self.tmp.name, "kp", ["999.1.1.0/24"])
        with self.assertRaises(GeoFilterError):
            CountryFilter.load(self.tmp.name, ["kp"])
        write_country(self.tmp.name, "vn", ["14.0.0.0/16"], country="TH")
        with self.assertRaises(GeoFilterError):
            CountryFilter.load(self.tmp.name, ["vn"])

    def test_refuses_private_global_and_scoped_ranges(self):
        for ipv4, ipv6 in ((["0.0.0.0/0"], []), (["10.0.0.0/16"], []),
                          ([], ["::/0"]), ([], ["2a00:1000::%zone/32"])):
            write_country(self.tmp.name, "ru", ipv4, ipv6)
            with self.assertRaises(GeoFilterError):
                CountryFilter.load(self.tmp.name, ["ru"])


class OverlappingRangesTest(unittest.TestCase):
    def test_nested_ranges_resolve_to_the_enclosing_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_country(tmp, "kz", ["5.3.0.0/16", "5.2.0.0/15", "5.4.0.0/16"])
            geo = CountryFilter.load(tmp, ["kz"])
            for ip in ("5.2.0.0", "5.3.1.1", "5.3.255.255"):
                self.assertEqual(str(geo.lookup(ip).network), "5.2.0.0/15")
            self.assertEqual(str(geo.lookup("5.4.0.0").network), "5.4.0.0/16")
            self.assertEqual(geo.range_count(), 2)


class CountryFilterConfigTest(unittest.TestCase):
    def test_default_is_empty(self):
        self.assertEqual(parse_config({}).country_filter, ())

    def test_codes_are_lowercased_and_deduplicated(self):
        self.assertEqual(parse_config({"CountryFilter": ["RU", "cn", "ru"]}).country_filter, ("ru", "cn"))

    def test_comma_separated_string_is_accepted(self):
        self.assertEqual(parse_config({"CountryFilter": "fr, ch,ru"}).country_filter, ("fr", "ch", "ru"))

    def test_invalid_codes_are_refused(self):
        for bad in (["russia"], ["r"], [1], 5, ["ru", ""]):
            with self.assertRaises(ConfigError):
                parse_config({"CountryFilter": bad})


class TargetsTest(unittest.TestCase):
    def test_version_of_ip_and_range(self):
        self.assertEqual((target_version("1.2.3.4"), target_version("5.3.0.0/16"), target_version("2a00::/32")), (4, 4, 6))

    def test_contains(self):
        self.assertTrue(target_contains("5.3.0.0/16", "5.3.9.9"))
        self.assertFalse(target_contains("5.3.0.0/16", "5.4.0.1"))
        self.assertTrue(target_contains("1.2.3.4", "1.2.3.4"))
        self.assertFalse(target_contains("5.3.0.0/16", "2a00::1"))

    def test_invalid_target_raises(self):
        with self.assertRaises(ValueError):
            target_version("garbage")


class RangeBansPersistTest(unittest.TestCase):
    def test_range_ban_survives_a_state_roundtrip(self):
        book = BanBook(60, 86400, 86400)
        book.ban("5.3.0.0/16", 0)
        restored = BanBook(60, 86400, 86400)
        restored.load_dict(book.to_dict())
        self.assertTrue(restored.is_banned("5.3.0.0/16", 30))
        self.assertEqual(restored.ban("5.3.0.0/16", 1000).strike, 2)

    def test_state_ignores_unsafe_expirations_and_canonicalizes_mapped_keys(self):
        book = BanBook(60, 86400, 86400)
        book.load_dict({"version": 1, "bans": {
            "5.3.0.0/16": float("inf"), "6.0.0.0/8": 60,
            "5.4.0.0/16": float("nan"), "::ffff:5.3.1.1": 60,
        }, "strikes": {}}, now=0)
        self.assertEqual(book.active(), {"5.3.1.1": 60})


class LinuxRangeBanTest(unittest.TestCase):
    def test_range_is_passed_to_iptables_as_source(self):
        with mock.patch("firewall_linux._run", return_value=(0, "")) as run:
            firewall = LinuxFirewall(parse_config({}))
            firewall._versions = [4, 6]
            self.assertTrue(firewall.ban("5.3.0.0/16", 60))
            self.assertTrue(firewall.ban("2a00:1000::/32", 60))
        commands = [call.args[0] for call in run.call_args_list]
        self.assertIn(["iptables", "-w", "-I", "OPEN77_DDOS", "3", "-s", "5.3.0.0/16", "-j", "DROP"], commands)
        self.assertEqual(commands[1][0], "ip6tables")

    def test_failed_release_is_retained_and_retried(self):
        firewall = LinuxFirewall(parse_config({}))
        firewall._versions = [4]
        with mock.patch("firewall_linux._run", side_effect=[
                (0, ""), (1, "failed"), (0, "-A OPEN77_DDOS -s 5.3.0.0/16 -j DROP"), (0, "")]):
            self.assertTrue(firewall.ban("5.3.0.0/16", 60))
            self.assertFalse(firewall.unban("5.3.0.0/16"))
            self.assertTrue(firewall.unban("5.3.0.0/16"))


class WindowsRangeBanTest(unittest.TestCase):
    def test_ipv4_and_ipv6_are_written_in_one_batch(self):
        firewall = WindowsFirewall(parse_config({"UdpPorts": []}))
        targets = {"5.3.0.0/16": 60, "2a00:1000::/32": 60}
        with mock.patch("firewall_windows._netsh", return_value=(0, "")) as run:
            self.assertEqual(firewall.ban_batch(targets), set(targets))
        run.assert_called_once_with(["set", "rule", "name=open77-ddos-ban-tcp", "new",
                                    "remoteip=2a00:1000::/32,5.3.0.0/16"])

    def test_rejected_netsh_command_does_not_confirm_a_ban(self):
        firewall = WindowsFirewall(parse_config({"UdpPorts": []}))
        with mock.patch("firewall_windows._netsh", side_effect=[(1, "rejected"), (0, "")]):
            self.assertFalse(firewall.ban("5.3.0.0/16", 60))
        self.assertEqual(firewall._banned, {})

class GuardCountryFilterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        write_country(self.tmp.name, "ru", ["5.3.0.0/16"])
        write_country(self.tmp.name, "cn", ["1.0.1.0/24"])
        self.now = [1000.0]
        self.rows = []
        self.udp = []

    def make(self, countries=("ru", "cn"), **overrides):
        cfg = parse_config({"StateFile": os.path.join(self.tmp.name, "s.json"), **overrides})
        self.fw = FakeFirewall()
        geo = CountryFilter.load(self.tmp.name, countries)
        guard = Guard(cfg, self.fw, lambda: iter(self.rows), lambda ports: list(self.udp),
                      clock=lambda: self.now[0], geo=geo)
        guard.start()
        return guard

    def tcp(self, ip, port=11779, state="ESTABLISHED"):
        self.rows = [TcpRow(port, ip, 40000, state)]

    def test_one_connection_from_a_filtered_range_bans_the_whole_range(self):
        guard = self.make()
        self.tcp("5.3.1.1")
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [("ban", "5.3.0.0/16", 60)])

    def test_syn_from_a_filtered_range_does_not_trigger_a_geo_ban(self):
        guard = self.make()
        self.tcp("5.3.1.1", state="SYN_RECV")
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [])

    def test_other_addresses_of_a_banned_range_do_not_ban_again(self):
        guard = self.make()
        self.tcp("5.3.1.1")
        guard.scan_once()
        self.tcp("5.3.200.9")
        guard.scan_once()
        self.assertEqual(len(self.fw.of("ban")), 1)
        self.assertEqual(len(self.fw.of("kill")), 1)  # no subprocess storm while the range is banned

    def test_repeat_offence_escalates_for_the_range(self):
        guard = self.make()
        self.tcp("5.3.1.1")
        guard.scan_once()
        self.now[0] += 61
        self.rows = []
        guard.scan_once()
        self.assertEqual(self.fw.of("unban"), [("unban", "5.3.0.0/16")])
        self.tcp("5.3.9.9")
        guard.scan_once()
        self.assertEqual([c[2] for c in self.fw.of("ban")], [60, 120])

    def test_persistent_connection_does_not_reban_after_expiry(self):
        guard = self.make()
        self.tcp("5.3.1.1")
        guard.scan_once()
        self.now[0] += 60
        guard.scan_once()
        self.assertEqual([c[2] for c in self.fw.of("ban")], [60])
        self.assertEqual(self.fw.of("unban"), [("unban", "5.3.0.0/16")])

    def test_large_allocation_is_bounded_and_mapped_allowlist_is_applied(self):
        write_country(self.tmp.name, "ru", ["5.2.0.0/15"])
        guard = self.make(Allowlist=["::ffff:5.3.9.9/128"])
        self.tcp("5.3.9.9")
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [])
        self.tcp("5.3.1.1")
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [("ban", "5.3.1.1", 60)])
        self.tcp("5.2.1.1")
        guard.scan_once()
        self.assertEqual(self.fw.of("ban")[-1], ("ban", "5.2.1.1", 60))
        guard = self.make(countries=())
        self.assertEqual(self.fw.of("restore"), [("restore", {})])
        guard = self.make()
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [("ban", "5.2.0.0/16", 60)])

    def test_range_holding_an_allowlisted_address_falls_back_to_the_single_ip(self):
        guard = self.make(Allowlist=["5.3.9.9"])
        self.tcp("5.3.1.1")
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [("ban", "5.3.1.1", 60)])

    def test_allowlisted_address_itself_is_never_banned(self):
        guard = self.make(Allowlist=["5.3.9.9"])
        self.tcp("5.3.9.9")
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [])

    def test_udp_threshold_only_bans_the_observed_ip(self):
        guard = self.make(MaxUdpFlows=1)
        self.udp = [("1.0.1.77", 4000), ("1.0.1.77", 4001)]
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [("ban", "1.0.1.77", 60)])

    def test_addresses_outside_the_filter_and_unmonitored_ports_are_ignored(self):
        guard = self.make()
        self.tcp("8.8.8.8")
        guard.scan_once()
        self.tcp("5.3.1.1", port=22)
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [])

    def test_no_country_filter_means_no_geo_ban(self):
        guard = self.make(countries=())
        self.tcp("5.3.1.1")
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [])

    def test_dry_run_never_touches_the_firewall(self):
        guard = self.make(EnableFirewallBlock=False)
        self.tcp("5.3.1.1")
        guard.scan_once()
        self.assertEqual(self.fw.calls, [])
        guard.stop()
        guard = self.make()
        self.assertEqual(self.fw.of("restore"), [("restore", {})])


if __name__ == "__main__":
    unittest.main()
