import unittest

from cacti_shield.dbaudit import run_db_audit
from cacti_shield.db import Db
from cacti_shield.models import Severity, worst

from .helpers import make_db


def ids(findings):
    return {f.id: f for f in findings}


class DbAuditTests(unittest.TestCase):
    def test_clean_install(self):
        found = ids(run_db_audit(make_db()))
        self.assertEqual(set(found), {"DB-OK"})

    def test_guest_active(self):
        found = ids(run_db_audit(make_db(guest_open=True)))
        self.assertEqual(found["DB-GUEST-ACTIVE"].severity, Severity.CRITICAL)

    def test_auth_disabled(self):
        found = ids(run_db_audit(make_db(auth_method="0")))
        self.assertEqual(found["DB-AUTH-NONE"].severity, Severity.CRITICAL)

    def test_guest_profile_injection_artifact(self):
        db = make_db(
            guest_open=True,
            user_settings=[(2, "num_rows", "10'; --"), (2, "theme", "classic")],
        )
        found = ids(run_db_audit(db))
        self.assertEqual(found["DB-GUEST-TAINTED"].severity, Severity.CRITICAL)
        rows = found["DB-GUEST-TAINTED"].evidence["rows"]
        self.assertEqual(rows[0]["name"], "num_rows")

    def test_benign_guest_rows_are_medium(self):
        db = make_db(user_settings=[(2, "num_rows", "30")])
        found = ids(run_db_audit(db))
        self.assertEqual(found["DB-GUEST-PROFILE-ROWS"].severity, Severity.MEDIUM)

    def test_non_guest_numeric_taint(self):
        db = make_db(user_settings=[(1, "treeview_graphs_per_page", "abc")])
        found = ids(run_db_audit(db))
        self.assertEqual(found["DB-NUMERIC-TAINTED"].severity, Severity.HIGH)

    def test_shell_metacharacters_in_path_setting(self):
        db = make_db(extra_settings={"path_php_binary": "/usr/bin/php; id"})
        found = ids(run_db_audit(db))
        self.assertEqual(found["DB-SETTINGS-META"].severity, Severity.CRITICAL)
        self.assertEqual(worst(found.values()), Severity.CRITICAL)

    def test_dormant_guest_is_low(self):
        db = make_db()
        db.conn.execute("UPDATE user_auth SET enabled = 'on' WHERE username = 'guest'")
        found = ids(run_db_audit(db))
        self.assertEqual(found["DB-GUEST-DORMANT"].severity, Severity.LOW)

    def test_db_wrapper_refuses_writes(self):
        db = make_db()
        for sql in ("DELETE FROM settings", "UPDATE settings SET value = 'x'",
                    "SELECT 1; DROP TABLE settings"):
            with self.assertRaises(ValueError):
                db.query(sql)


if __name__ == "__main__":
    unittest.main()
