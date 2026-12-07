import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

import _path  # noqa: F401
from banner import WEBSITE, render_banner
from banbook import BanBook, StateStore
from config import ConfigError, parse_config
from guard import Guard
from net_linux import TcpRow, normalize_ip, parse_conntrack_udp, parse_proc_tcp, read_udp_flows
from tracker import FlowTracker

TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue\n"


class BanBookTest(unittest.TestCase):
    def test_duration_is_base_times_strike_count(self):
        book = BanBook(60, 86400, 86400)
        self.assertEqual([book.ban("1.1.1.1", t).duration for t in (0, 1000, 2000)], [60, 120, 180])

    def test_duration_is_capped(self):
        book = BanBook(60, 100, 86400)
        book.ban("1.1.1.1", 0)
        self.assertEqual(book.ban("1.1.1.1", 1000).duration, 100)

    def test_strikes_restart_after_quiet_period(self):
        book = BanBook(60, 86400, 1000)
        book.ban("1.1.1.1", 0)
        self.assertEqual(book.ban("1.1.1.1", 5000).strike, 1)

    def test_strikes_are_per_ip(self):
        book = BanBook(60, 86400, 86400)
        book.ban("1.1.1.1", 0)
        self.assertEqual(book.ban("2.2.2.2", 0).strike, 1)

    def test_ban_expires(self):
        book = BanBook(60, 86400, 86400)
        book.ban("1.1.1.1", 0)
        self.assertTrue(book.is_banned("1.1.1.1", 59))
        self.assertEqual(book.expire(60), ["1.1.1.1"])
        self.assertFalse(book.is_banned("1.1.1.1", 60))

    def test_state_roundtrip_and_corrupt_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.json")
            book = BanBook(60, 86400, 86400)
            book.ban("1.1.1.1", 0)
            StateStore(path).save(book)
            restored = BanBook(60, 86400, 86400)
            StateStore(path).load(restored)
            self.assertEqual(restored.ban("1.1.1.1", 1000).strike, 2)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("{broken")
            empty = BanBook(60, 86400, 86400)
            StateStore(path).load(empty)
            self.assertEqual(empty.active(), {})


class ConfigTest(unittest.TestCase):
    def test_defaults_target_the_open77_ports(self):
        cfg = parse_config({})
        self.assertEqual((cfg.udp_ports, cfg.tcp_ports), ((11778,), (11779,)))
        self.assertEqual(cfg.ban_base_seconds, 60)

    def test_rejects_unknown_key(self):
        with self.assertRaises(ConfigError):
            parse_config({"MaxConnection": 3})

    def test_rejects_bad_port_and_bad_cidr(self):
        with self.assertRaises(ConfigError):
            parse_config({"TcpPorts": [70000]})
        with self.assertRaises(ConfigError):
            parse_config({"Allowlist": ["not-an-ip"]})

    def test_rejects_max_below_base(self):
        with self.assertRaises(ConfigError):
            parse_config({"BanBaseSeconds": 100, "BanMaxSeconds": 10})


class ParsingTest(unittest.TestCase):
    def test_parse_ipv4_row(self):
        row = TCP_HEADER + "   0: 0100007F:2B03 0200A8C0:D431 01 00000000:00000000\n"
        self.assertEqual(list(parse_proc_tcp(row, ipv6=False)),
                         [TcpRow(11011, "192.168.0.2", 54321, "ESTABLISHED")])

    def test_ipv4_mapped_ipv6_collapses_to_ipv4(self):
        remote = "0000000000000000FFFF00000200A8C0"
        row = TCP_HEADER + f"   0: {'0' * 32}:2B03 {remote}:D431 03 0:0\n"
        parsed = list(parse_proc_tcp(row, ipv6=True))
        self.assertEqual((parsed[0].remote_ip, parsed[0].state), ("192.168.0.2", "SYN_RECV"))

    def test_malformed_rows_are_skipped(self):
        self.assertEqual(list(parse_proc_tcp(TCP_HEADER + "garbage\n", ipv6=False)), [])

    def test_conntrack_udp_flows(self):
        text = ("ipv4     2 udp      17 25 src=1.2.3.4 dst=5.6.7.8 sport=5000 dport=11778 [UNREPLIED] "
                "src=5.6.7.8 dst=1.2.3.4 sport=11778 dport=5000 use=2\n"
                "ipv4     2 tcp      6 100 src=1.2.3.4 dst=5.6.7.8 sport=5000 dport=11778 use=2\n"
                "ipv4     2 udp      17 25 src=9.9.9.9 dst=5.6.7.8 sport=1 dport=53 use=2\n")
        self.assertEqual(list(parse_conntrack_udp(text, frozenset({11778}))), [("1.2.3.4", 5000)])

    def test_missing_procfs_uses_conntrack_for_both_ip_families(self):
        samples = [
            subprocess.CompletedProcess([], 0, "ipv4 2 udp 17 20 src=1.2.3.4 sport=5000 dport=11778\n"),
            subprocess.CompletedProcess([], 0, "ipv6 10 udp 17 20 src=2001:4860::1 sport=6000 dport=11778\n"),
        ]
        with mock.patch("net_linux.open", side_effect=FileNotFoundError, create=True), \
                mock.patch("net_linux.shutil.which", return_value="/usr/sbin/conntrack"), \
                mock.patch("net_linux.subprocess.run", side_effect=samples) as run:
            self.assertEqual(read_udp_flows(frozenset({11778})),
                             [("1.2.3.4", 5000), ("2001:4860::1", 6000)])
        self.assertEqual([call.args[0][-2:] for call in run.call_args_list], [["-f", "ipv4"], ["-f", "ipv6"]])
        self.assertIn("--dport", run.call_args.args[0])

    def test_failed_conntrack_command_is_not_an_empty_snapshot(self):
        samples = [subprocess.CompletedProcess([], 0, ""), subprocess.CompletedProcess([], 1, "")]
        with mock.patch("net_linux.open", side_effect=PermissionError, create=True), \
                mock.patch("net_linux.shutil.which", return_value="/usr/sbin/conntrack"), \
                mock.patch("net_linux.subprocess.run", side_effect=samples):
            self.assertIsNone(read_udp_flows(frozenset({11778})))

    def test_normalize_ip(self):
        import ipaddress
        self.assertEqual(normalize_ip(ipaddress.ip_address("::ffff:1.2.3.4")), "1.2.3.4")


class TrackerTest(unittest.TestCase):
    def test_counts_distinct_ports_inside_window_only(self):
        tracker = FlowTracker(5)
        tracker.observe("1.1.1.1", 1, 0)
        tracker.observe("1.1.1.1", 2, 4)
        tracker.observe("1.1.1.1", 2, 4.5)
        self.assertEqual(tracker.count("1.1.1.1"), 2)
        tracker.prune(6)
        self.assertEqual(tracker.count("1.1.1.1"), 1)
        tracker.prune(20)
        self.assertEqual(tracker.ips(), [])


class FakeFirewall:
    def __init__(self):
        self.calls = []

    def setup(self): self.calls.append(("setup",))
    def restore(self, bans, now): self.calls.append(("restore", dict(bans)))
    ban_ok = True

    def ban(self, ip, seconds):
        self.calls.append(("ban", ip, seconds))
        return self.ban_ok
    def unban(self, ip): self.calls.append(("unban", ip))
    def kill_tcp(self, ip, ports): self.calls.append(("kill", ip))
    def commit(self): pass
    def teardown(self): self.calls.append(("teardown",))

    def of(self, kind):
        return [c for c in self.calls if c[0] == kind]


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = [1000.0]
        self.rows = []
        self.udp = []

    def make(self, **overrides):
        cfg = parse_config({"StateFile": os.path.join(self.tmp.name, "s.json"), "MaxTcpFlows": 3,
                            "MaxUdpFlows": 2, "MaxSynRecv": 2, **overrides})
        self.fw = FakeFirewall()
        guard = Guard(cfg, self.fw, lambda: iter(self.rows), lambda ports: list(self.udp),
                      clock=lambda: self.now[0])
        guard.start()
        return guard

    def flood(self, ip, count, port=11779):
        self.rows = [TcpRow(port, ip, 40000 + i, "ESTABLISHED") for i in range(count)]

    def test_flood_is_banned_for_60_seconds_first(self):
        guard = self.make()
        self.flood("6.6.6.6", 4)
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [("ban", "6.6.6.6", 60)])

    def test_below_limit_is_not_banned(self):
        guard = self.make()
        self.flood("6.6.6.6", 3)
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [])

    def test_second_offence_doubles_the_ban_then_expiry_unbans(self):
        guard = self.make()
        self.flood("6.6.6.6", 4)
        guard.scan_once()
        self.now[0] += 61
        self.rows = []
        guard.scan_once()
        self.assertEqual(self.fw.of("unban"), [("unban", "6.6.6.6")])
        self.flood("6.6.6.6", 4)
        guard.scan_once()
        self.assertEqual([c[2] for c in self.fw.of("ban")], [60, 120])

    def test_allowlisted_ip_is_never_banned(self):
        guard = self.make()
        self.flood("127.0.0.1", 50)
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [])

    def test_unmonitored_port_is_ignored(self):
        guard = self.make()
        self.flood("6.6.6.6", 50, port=22)
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [])

    def test_syn_flood_is_banned(self):
        guard = self.make()
        self.rows = [TcpRow(11779, "6.6.6.6", 40000 + i, "SYN_RECV") for i in range(3)]
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [("ban", "6.6.6.6", 60)])

    def test_udp_flow_flood_is_banned(self):
        guard = self.make()
        self.udp = [("7.7.7.7", 1000 + i) for i in range(3)]
        guard.scan_once()
        self.assertEqual(self.fw.of("ban"), [("ban", "7.7.7.7", 60)])

    def test_bans_survive_restart(self):
        guard = self.make()
        self.flood("6.6.6.6", 4)
        guard.scan_once()
        self.now[0] += 10
        self.make()
        self.assertEqual(self.fw.of("restore")[0][1].keys(), {"6.6.6.6"})

    def test_flows_lingering_after_a_ban_never_cause_a_reban(self):
        guard = self.make()
        self.flood("6.6.6.6", 4)
        guard.scan_once()
        for _ in range(3):  # same entries stay in the kernel table through the ban and after it
            self.now[0] += 30
            guard.scan_once()
        self.assertEqual(len(self.fw.of("ban")), 1)
        self.assertEqual(len(self.fw.of("unban")), 1)

    def test_refused_ban_is_not_recorded_and_is_retried_later(self):
        guard = self.make()
        self.fw.ban_ok = False
        self.flood("6.6.6.6", 4)
        guard.scan_once()
        guard.scan_once()  # still inside the retry delay: no hammering
        self.assertEqual(len(self.fw.of("ban")), 1)
        self.fw.ban_ok = True
        self.now[0] += 31
        self.rows = []
        guard.scan_once()
        self.flood("6.6.6.6", 4)
        guard.scan_once()
        self.assertEqual([c[2] for c in self.fw.of("ban")], [60, 60])

    def test_stop_lifts_the_firewall_rules(self):
        guard = self.make()
        guard.stop()
        self.assertEqual(self.fw.of("teardown"), [("teardown",)])

    def test_allowlisted_ip_in_state_is_not_restored(self):
        guard = self.make()
        self.flood("6.6.6.6", 4)
        guard.scan_once()
        self.make(Allowlist=["6.6.6.6/32"])
        self.assertEqual(self.fw.of("restore")[0][1], {})

    def test_dry_run_never_touches_the_firewall(self):
        guard = self.make(EnableFirewallBlock=False)
        self.flood("6.6.6.6", 4)
        guard.scan_once()
        self.assertEqual(self.fw.calls, [])


class VersionTest(unittest.TestCase):
    def test_release_is_0_0_2_and_shown_in_the_banner(self):
        from version import __version__
        self.assertEqual(__version__, "0.0.2")
        self.assertIn("v0.0.2", render_banner(color=False))


class ColorChoiceTest(unittest.TestCase):
    def test_env_override_forces_or_disables_colour(self):
        from unittest import mock
        from banner import wants_color
        with mock.patch.dict(os.environ, {"OPEN77_DDOS_COLOR": "always"}):
            self.assertTrue(wants_color())
        with mock.patch.dict(os.environ, {"OPEN77_DDOS_COLOR": "never"}):
            self.assertFalse(wants_color())
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=True):
            self.assertFalse(wants_color())


class BannerTest(unittest.TestCase):
    def test_plain_banner_has_site_name_and_no_escape_codes(self):
        text = render_banner(color=False)
        self.assertIn(WEBSITE, text)
        self.assertIn("RS77", text)
        self.assertNotIn("", text)

    def test_color_banner_draws_the_logo_and_brand_colours(self):
        text = render_banner(color=True)
        self.assertIn(WEBSITE, text)
        self.assertIn("38;2;90;246;255", text)  # brand cyan
        self.assertIn("▀", text)


if __name__ == "__main__":
    unittest.main()
