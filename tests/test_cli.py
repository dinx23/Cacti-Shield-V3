import contextlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cacti_shield import alerts
from cacti_shield.cli import main
from cacti_shield.models import Finding, Severity, grade, score
from cacti_shield.render import render_nginx

from .helpers import SCHEMA, StubCacti, make_db


def run_cli(*argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    saved = dict(os.environ)
    os.environ.update(env or {})
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.dir.name)

    def tearDown(self):
        self.dir.cleanup()

    def sqlite_url(self, guest_open):
        path = self.tmp / "cacti.db"
        self.db_path = path
        conn = sqlite3.connect(path)
        conn.executescript(SCHEMA)
        conn.execute("INSERT INTO user_auth VALUES (2, 'guest', ?)", ("on" if guest_open else "",))
        conn.execute("INSERT INTO settings VALUES ('guest_user', ?)", ("guest" if guest_open else "0",))
        conn.execute("INSERT INTO settings VALUES ('path_php_binary', '/usr/bin/php')")
        conn.commit()
        conn.close()
        return "sqlite:" + path.as_uri().removeprefix("file:")

    def test_audit_clean_install_exits_zero(self):
        with StubCacti("closed") as stub:
            code, out, _ = run_cli("audit", "--url", stub.url, "--db-url", self.sqlite_url(False))
        self.assertEqual(code, 0, out)
        self.assertIn("security score", out)

    def test_audit_guest_open_exits_two(self):
        with StubCacti("open") as stub:
            code, out, _ = run_cli("audit", "--url", stub.url, "--db-url", self.sqlite_url(True))
        self.assertEqual(code, 2)
        self.assertIn("PROBE-GUEST-OPEN", out)
        self.assertIn("DB-GUEST-ACTIVE", out)

    def test_json_output_and_jsonl_alerts(self):
        alerts_file = self.tmp / "alerts.jsonl"
        code, out, _ = run_cli(
            "audit", "--db-url", self.sqlite_url(True), "--format", "json",
            "--alerts-jsonl", str(alerts_file),
        )
        self.assertEqual(code, 2)
        data = json.loads(out)
        self.assertLess(data["score"], 100)
        lines = [json.loads(l) for l in alerts_file.read_text().splitlines()]
        self.assertTrue(any(l["id"] == "DB-GUEST-ACTIVE" for l in lines))

    def test_baseline_roundtrip_via_cli(self):
        url = self.sqlite_url(False)
        base = str(self.tmp / "b.json")
        env = {"CACTI_SHIELD_HMAC_KEY": "k"}
        code, out, _ = run_cli("baseline", "create", "--file", base, "--db-url", url, env=env)
        self.assertEqual(code, 0)
        self.assertIn("signed with HMAC", out)
        code, _, _ = run_cli("baseline", "check", "--file", base, "--db-url", url, env=env)
        self.assertEqual(code, 0)
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE settings SET value = '/tmp/evil' WHERE name = 'path_php_binary'")
        conn.commit()
        conn.close()
        code, out, _ = run_cli("baseline", "check", "--file", base, "--db-url", url, env=env)
        self.assertEqual(code, 1)  # HIGH, not CRITICAL
        self.assertIn("BASE-CHANGED", out)

    def test_scan_logs_command(self):
        log = self.tmp / "access.log"
        log.write_text(
            '203.0.113.9 - - [30/Nov/2026:10:00:01 +0000] "POST /auth_profile.php?action=save HTTP/1.1" 200 5 "-" "x" has_session=1\n'
            '203.0.113.9 - - [30/Nov/2026:10:00:03 +0000] "GET /graph_realtime.php HTTP/1.1" 200 5 "-" "x"\n'
        )
        code, out, err = run_cli("scan-logs", str(log))
        self.assertEqual(code, 2)
        self.assertIn("LS005", out)
        self.assertIn("scanned 2 log lines", err)

    def test_audit_needs_a_target(self):
        with self.assertRaises(SystemExit):
            run_cli("audit")

    def test_bad_db_url_reports_error(self):
        code, _, err = run_cli("audit", "--db-url", "ftp://nope")
        self.assertEqual(code, 3)
        self.assertIn("error", err)

    def test_render_nginx(self):
        text = render_nginx("cacti.example.com", ["10.0.0.0/8", "192.168.1.5"], "127.0.0.1:8080",
                            "/etc/ssl/cert.pem", "/etc/ssl/key.pem")
        self.assertIn("allow 10.0.0.0/8;", text)
        self.assertIn("allow 192.168.1.5/32;", text)
        self.assertIn("deny all;", text)
        self.assertNotIn("{{", text)

    def test_render_nginx_validates_input(self):
        with self.assertRaises(ValueError):
            render_nginx("evil;host", ["10.0.0.0/8"], "127.0.0.1:8080", "/a", "/b")
        with self.assertRaises(ValueError):
            render_nginx("ok.example", [], "127.0.0.1:8080", "/a", "/b")
        with self.assertRaises(ValueError):
            render_nginx("ok.example", ["not-a-cidr"], "127.0.0.1:8080", "/a", "/b")


class ModelTests(unittest.TestCase):
    def test_score_and_grade(self):
        self.assertEqual(score([]), 100)
        self.assertEqual(score([Finding("x", Severity.CRITICAL, "t")]), 60)
        self.assertEqual(score([Finding("x", Severity.CRITICAL, "t")] * 5), 0)
        self.assertEqual(grade(95), "A")
        self.assertEqual(grade(10), "F")

    def test_webhook_rejects_bad_scheme(self):
        with self.assertRaises(ValueError):
            alerts.post_webhook([Finding("x", Severity.HIGH, "t")], "file:///etc/passwd")


if __name__ == "__main__":
    unittest.main()
