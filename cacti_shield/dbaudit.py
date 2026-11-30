"""Database checks: guest exposure, tainted profile settings, poisoned path/poller settings.

These are read-only SELECTs against user_auth, settings and settings_user. Column and
setting names follow Cacti 1.2.x; verify against your version if a check looks empty.
"""

from __future__ import annotations

import re

from .db import Db
from .models import Finding, Severity
from .patterns import (
    QUOTE_OR_META_RE,
    SHELL_META_RE,
    SQLISH_RE,
    clean,
    is_int_like,
    is_numeric_name,
)

GUEST_USERNAMES = {"guest"}
# Settings that decide which binaries or commands the poller and web tier run.
POLLER_KEY_RE = re.compile(r"^(path_|realtime)|binary|command|cmd|script", re.I)


def _truthy_mapping(value) -> bool:
    return value not in (None, "", "0", 0)


def check_auth_method(db: Db) -> list[Finding]:
    rows = db.query("SELECT value FROM settings WHERE name = 'auth_method'")
    if rows and str(rows[0]["value"]) == "0":
        return [
            Finding(
                "DB-AUTH-NONE",
                Severity.CRITICAL,
                "Cacti authentication is turned off",
                "settings.auth_method is 0, so the console requires no login.",
                "Set Authentication Method to Builtin (or LDAP/SSO) and restart sessions.",
            )
        ]
    return []


def check_guest(db: Db) -> tuple[list[Finding], set[int]]:
    mapping_rows = db.query("SELECT value FROM settings WHERE name = 'guest_user'")
    mapped = mapping_rows[0]["value"] if mapping_rows else ""
    mapped_active = _truthy_mapping(mapped)

    users = db.query("SELECT id, username, enabled FROM user_auth")
    guests = [
        u
        for u in users
        if str(u["username"]).lower() in GUEST_USERNAMES or (mapped_active and u["username"] == mapped)
    ]
    guest_ids = {int(u["id"]) for u in guests}
    enabled_guests = [u for u in guests if str(u["enabled"]).lower() in ("on", "1", "true")]

    findings: list[Finding] = []
    if mapped_active and enabled_guests:
        findings.append(
            Finding(
                "DB-GUEST-ACTIVE",
                Severity.CRITICAL,
                "Guest access is active in the database",
                f"guest_user maps to {clean(mapped)!r} and that account is enabled. Anonymous "
                "visitors get a session, which is the precondition for 4HTTP2SHELL.",
                "Set the Guest User setting to 'No User' and disable the guest account.",
                {"guest_accounts": [clean(u["username"]) for u in enabled_guests]},
            )
        )
    elif mapped_active:
        findings.append(
            Finding(
                "DB-GUEST-MAPPING",
                Severity.MEDIUM,
                "guest_user is set but the account is disabled or missing",
                f"Mapping value {clean(mapped)!r}. A later re-enable would silently open guest access.",
                "Set Guest User to 'No User'.",
            )
        )
    elif enabled_guests:
        findings.append(
            Finding(
                "DB-GUEST-DORMANT",
                Severity.LOW,
                "A guest account is enabled but not mapped",
                "Not exploitable today; one settings change away from exposure.",
                "Disable the account unless you need it.",
            )
        )
    return findings, guest_ids


def check_profile_settings(db: Db, guest_ids: set[int]) -> list[Finding]:
    rows = db.query("SELECT user_id, name, value FROM settings_user")
    guest_rows, tainted_guest, tainted_other = [], [], []
    for row in rows:
        name, value = str(row["name"]), str(row["value"] if row["value"] is not None else "")
        is_guest = int(row["user_id"]) in guest_ids
        numeric = is_numeric_name(name)
        bad_numeric = numeric and not is_int_like(value)
        injected = bool(SQLISH_RE.search(value) or (numeric and QUOTE_OR_META_RE.search(value)))
        sample = {"user_id": int(row["user_id"]), "name": clean(name, 60), "value": clean(value, 80)}
        if is_guest:
            guest_rows.append(sample)
            if bad_numeric or injected:
                tainted_guest.append(sample)
        elif bad_numeric:
            tainted_other.append(sample)

    findings: list[Finding] = []
    if tainted_guest:
        findings.append(
            Finding(
                "DB-GUEST-TAINTED",
                Severity.CRITICAL,
                "Guest profile settings contain injection-like or non-numeric data",
                "Possible stored-injection artifact. Treat the host as compromised until proven otherwise.",
                "Isolate the host, follow docs/INCIDENT_RESPONSE.md, then delete the rows.",
                {"rows": tainted_guest[:10]},
            )
        )
    if tainted_other:
        findings.append(
            Finding(
                "DB-NUMERIC-TAINTED",
                Severity.HIGH,
                "Numeric profile settings hold non-numeric values",
                "Page-size style settings should be integers.",
                "Inspect the rows, identify who wrote them, and reset the settings.",
                {"rows": tainted_other[:10]},
            )
        )
    if guest_rows and not tainted_guest:
        findings.append(
            Finding(
                "DB-GUEST-PROFILE-ROWS",
                Severity.MEDIUM,
                "The guest user has stored profile settings",
                "Guests should not persist settings; legacy installs sometimes do, so confirm the values are benign.",
                "Remove the rows and block guest profile writes at the proxy.",
                {"rows": guest_rows[:10]},
            )
        )
    return findings


def check_poller_settings(db: Db) -> list[Finding]:
    rows = db.query("SELECT name, value FROM settings")
    bad = [
        {"name": clean(r["name"], 60), "value": clean(r["value"] or "", 80)}
        for r in rows
        if POLLER_KEY_RE.search(str(r["name"])) and SHELL_META_RE.search(str(r["value"] or ""))
    ]
    if not bad:
        return []
    return [
        Finding(
            "DB-SETTINGS-META",
            Severity.CRITICAL,
            "Shell metacharacters found in path/poller settings",
            "Binary-path and command-style settings should never contain ; | & ` $ < > or newlines. "
            "This is how a database write becomes command execution.",
            "Restore the values from a known-good backup and investigate how they were changed.",
            {"settings": bad[:10]},
        )
    ]


def run_db_audit(db: Db) -> list[Finding]:
    findings = check_auth_method(db)
    guest_findings, guest_ids = check_guest(db)
    findings += guest_findings
    findings += check_profile_settings(db, guest_ids)
    findings += check_poller_settings(db)
    if not findings:
        findings.append(
            Finding("DB-OK", Severity.INFO, "Database checks found no guest exposure or tampering")
        )
    return findings
