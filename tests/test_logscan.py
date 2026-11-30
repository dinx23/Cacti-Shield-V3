import unittest

from cacti_shield.logscan import LogScanConfig, parse_line, scan_lines
from cacti_shield.models import Severity


def line(ip, second, request, status=200, extra=""):
    return (
        f'{ip} - - [30/Nov/2026:10:00:{second:02d} +0000] "{request} HTTP/1.1" '
        f'{status} 512 "-" "test-agent"{extra}'
    )


def run(lines, **cfg):
    findings, stats = scan_lines(lines, LogScanConfig(**cfg) if cfg else None)
    return {f.id: f for f in findings}, stats


class LogScanTests(unittest.TestCase):
    def test_parse_line_with_session_field(self):
        entry = parse_line(line("203.0.113.9", 1, "POST /auth_profile.php?action=save", extra=" has_session=0"))
        self.assertEqual(entry.ip, "203.0.113.9")
        self.assertEqual(entry.method, "POST")
        self.assertFalse(entry.has_session)

    def test_benign_traffic_is_quiet(self):
        found, stats = run([
            line("10.0.0.5", 1, "GET /index.php"),
            line("10.0.0.5", 2, "GET /graph_view.php?action=tree&rows=30"),
            line("10.0.0.5", 3, "POST /auth_profile.php?action=save", extra=" has_session=1"),
        ])
        self.assertEqual(found, {})
        self.assertEqual(stats["parsed"], 3)

    def test_non_numeric_param_with_sql_fragment_is_high(self):
        found, _ = run([line("198.51.100.7", 1, "GET /graph_view.php?action=preview&rows=10%27--%20x")])
        self.assertEqual(found["LS001"].severity, Severity.HIGH)

    def test_double_encoded_probe_is_decoded(self):
        found, _ = run([line("198.51.100.7", 1, "GET /graph_view.php?rows=10%2527")])
        self.assertIn("LS001", found)

    def test_profile_write_without_session(self):
        found, _ = run([line("203.0.113.9", 1, "POST /auth_profile.php?action=save", extra=" has_session=0")])
        self.assertEqual(found["LS002"].severity, Severity.HIGH)

    def test_attack_chain_correlation_is_critical(self):
        found, _ = run([
            line("203.0.113.9", 1, "POST /auth_profile.php?action=save", extra=" has_session=1"),
            line("203.0.113.9", 4, "GET /graph_realtime.php?action=countdown"),
        ])
        self.assertEqual(found["LS005"].severity, Severity.CRITICAL)
        self.assertEqual(found["LS005"].evidence["ip"], "203.0.113.9")

    def test_correlation_requires_same_ip_and_window(self):
        other_ip, _ = run([
            line("203.0.113.9", 1, "POST /auth_profile.php?action=save", extra=" has_session=1"),
            line("203.0.113.10", 4, "GET /graph_realtime.php"),
        ])
        self.assertNotIn("LS005", other_ip)
        too_late, _ = run([
            line("203.0.113.9", 1, "POST /auth_profile.php?action=save", extra=" has_session=1"),
            line("203.0.113.9", 30, "GET /graph_realtime.php"),
        ], window_seconds=10)
        self.assertNotIn("LS005", too_late)

    def test_traversal_and_command_fragments(self):
        found, _ = run([
            line("192.0.2.4", 1, "GET /index.php?file=../../etc/passwd"),
            line("192.0.2.4", 2, "GET /index.php?x=$(id)"),
        ])
        self.assertIn("LS006", found)
        self.assertIn("LS004", found)

    def test_findings_are_aggregated_per_ip(self):
        lines = [line("198.51.100.7", s, "GET /graph_view.php?rows=1%27") for s in range(1, 6)]
        found, _ = run(lines)
        self.assertEqual(found["LS001"].evidence["count"], 5)

    def test_log_injection_is_neutralised(self):
        found, _ = run([line("198.51.100.7", 1, "GET /graph_view.php?rows=1%27%0Aforged")])
        for sample in found["LS001"].evidence["samples"]:
            self.assertNotIn("\n", sample)

    def test_unparseable_lines_are_counted(self):
        _, stats = run(["garbage", "", line("10.0.0.5", 1, "GET /index.php")])
        self.assertEqual(stats, {"parsed": 1, "skipped": 1})


if __name__ == "__main__":
    unittest.main()
