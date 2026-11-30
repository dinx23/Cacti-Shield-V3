import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from cacti_shield import baseline
from cacti_shield.models import Severity

from .helpers import make_db

KEY = b"unit-test-key"


def ids(findings):
    return {f.id: f for f in findings}


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name) / "baseline.json"

    def tearDown(self):
        self.dir.cleanup()

    def test_unchanged_matches(self):
        db = make_db()
        baseline.create(self.path, db, KEY)
        self.assertEqual(set(ids(baseline.check(self.path, db, KEY))), {"BASE-OK"})

    def test_volatile_stats_are_ignored(self):
        db = make_db()
        baseline.create(self.path, db, KEY)
        db.conn.execute("UPDATE settings SET value = 'later' WHERE name = 'stats_poller'")
        self.assertEqual(set(ids(baseline.check(self.path, db, KEY))), {"BASE-OK"})

    def test_changed_path_setting_is_high(self):
        db = make_db()
        baseline.create(self.path, db, KEY)
        db.conn.execute("UPDATE settings SET value = '/tmp/x' WHERE name = 'path_php_binary'")
        found = ids(baseline.check(self.path, db, KEY))
        self.assertEqual(found["BASE-CHANGED"].severity, Severity.HIGH)
        self.assertEqual(found["BASE-CHANGED"].evidence["settings"], ["path_php_binary"])

    def test_added_setting_is_flagged(self):
        db = make_db()
        baseline.create(self.path, db, KEY)
        db.conn.execute("INSERT INTO settings VALUES ('realtime_cache_path', '/tmp')")
        self.assertIn("BASE-MEMBERSHIP", ids(baseline.check(self.path, db, KEY)))

    def test_tampered_baseline_is_critical(self):
        db = make_db()
        baseline.create(self.path, db, KEY)
        document = json.loads(self.path.read_text())
        document["entries"]["path_php_binary"] = "0" * 64
        self.path.write_text(json.dumps(document))
        found = ids(baseline.check(self.path, db, KEY))
        self.assertEqual(found["BASE-TAMPERED"].severity, Severity.CRITICAL)

    def test_wrong_key_does_not_verify(self):
        db = make_db()
        baseline.create(self.path, db, KEY)
        self.assertIn("BASE-TAMPERED", ids(baseline.check(self.path, db, b"other-key")))

    def test_missing_key_is_reported(self):
        db = make_db()
        baseline.create(self.path, db, KEY)
        self.assertIn("BASE-NO-KEY", ids(baseline.check(self.path, db, None)))

    def test_unsigned_baseline_still_detects_changes(self):
        db = make_db()
        baseline.create(self.path, db, None)
        db.conn.execute("UPDATE settings SET value = '/tmp/x' WHERE name = 'path_rrdtool'")
        self.assertIn("BASE-CHANGED", ids(baseline.check(self.path, db, None)))

    def test_file_is_private_and_stores_no_values(self):
        db = make_db()
        baseline.create(self.path, db, KEY)
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        # POSIX mode bits are not an access-control boundary on Windows.
        if os.name != "nt":
            self.assertEqual(mode & 0o077, 0)
        self.assertNotIn("/usr/bin/php", self.path.read_text())

    def test_unreadable_baseline(self):
        found = ids(baseline.check(self.path, make_db(), KEY))
        self.assertEqual(found["BASE-UNREADABLE"].severity, Severity.HIGH)


if __name__ == "__main__":
    unittest.main()
