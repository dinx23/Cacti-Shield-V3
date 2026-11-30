import unittest

from cacti_shield.advisories import is_affected, version_matches
from cacti_shield.models import Severity
from cacti_shield.probe import probe

from .helpers import StubCacti


def ids(findings):
    return {f.id: f for f in findings}


class ProbeTests(unittest.TestCase):
    def test_guest_open_is_critical(self):
        with StubCacti("open") as stub:
            found = ids(probe(stub.url))
        self.assertEqual(found["PROBE-GUEST-OPEN"].severity, Severity.CRITICAL)
        self.assertEqual(found["ADVISORY-4HTTP2SHELL"].severity, Severity.HIGH)

    def test_guest_closed_downgrades_the_advisory(self):
        with StubCacti("closed") as stub:
            found = ids(probe(stub.url))
        self.assertNotIn("PROBE-GUEST-OPEN", found)
        self.assertIn("PROBE-GUEST-CLOSED", found)
        self.assertEqual(found["ADVISORY-4HTTP2SHELL"].severity, Severity.MEDIUM)
        self.assertNotIn("ADVISORY-CVE-2026-39938", found)  # 1.2.31 contains that fix

    def test_untrusted_vantage_flags_exposure(self):
        with StubCacti("closed") as stub:
            found = ids(probe(stub.url, untrusted_vantage=True))
        self.assertEqual(found["PROBE-EXPOSED"].severity, Severity.HIGH)

    def test_unreachable_is_informational(self):
        found = probe("http://127.0.0.1:9", timeout=1)
        self.assertEqual(found[0].id, "PROBE-UNREACHABLE")
        self.assertEqual(found[0].severity, Severity.INFO)

    def test_rejects_non_http_urls(self):
        with self.assertRaises(ValueError):
            probe("file:///etc/passwd")


class VersionTests(unittest.TestCase):
    def test_comparisons(self):
        self.assertTrue(version_matches("1.2.30", "<=1.2.31"))
        self.assertTrue(version_matches("1.2.31", "<=1.2.31"))
        self.assertFalse(version_matches("1.2.32", "<=1.2.31"))
        self.assertFalse(version_matches("1.2.31", "<=1.2.30"))
        self.assertFalse(version_matches(None, "<=1.2.31"))
        self.assertTrue(version_matches("1.3", ">1.2.31"))

    def test_is_affected(self):
        self.assertTrue(is_affected("1.2.31", {"affected": ["<=1.2.31"]}))
        self.assertFalse(is_affected("1.2.31", {"affected": ["<=1.2.30"]}))


if __name__ == "__main__":
    unittest.main()
