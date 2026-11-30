"""Tamper-evident baseline of Cacti's poller- and path-related settings.

Only hashes are stored, never values. With an HMAC key (CACTI_SHIELD_HMAC_KEY) the
hashes are keyed and the file is signed, so an attacker who can write the baseline
cannot quietly rewrite it. Keep the file and the key off the Cacti host if you can.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from .db import Db
from .models import Finding, Severity
from .patterns import clean

DEFAULT_WATCH = r"^(path_|realtime|poller)|binary|command|cmd|script"
DEFAULT_IGNORE = r"(^stats_|last_?run|_time$|^date$)"
FORMAT_VERSION = 1


def _digest(name: str, value: str, key: bytes | None) -> str:
    material = f"{name}\0{value}".encode()
    if key:
        return hmac.new(key, material, hashlib.sha256).hexdigest()
    return hashlib.sha256(material).hexdigest()


def snapshot(db: Db, watch: str, ignore: str, key: bytes | None) -> dict[str, str]:
    watch_re, ignore_re = re.compile(watch, re.I), re.compile(ignore, re.I)
    entries = {}
    for row in db.query("SELECT name, value FROM settings"):
        name = str(row["name"])
        if watch_re.search(name) and not ignore_re.search(name):
            entries[name] = _digest(name, str(row["value"] if row["value"] is not None else ""), key)
    return entries


def _canonical(meta: dict, entries: dict) -> bytes:
    return json.dumps({"meta": meta, "entries": entries}, sort_keys=True, separators=(",", ":")).encode()


def _sign(meta: dict, entries: dict, key: bytes) -> str:
    return hmac.new(key, _canonical(meta, entries), hashlib.sha256).hexdigest()


def create(path: str | Path, db: Db, key: bytes | None = None, watch: str = DEFAULT_WATCH,
           ignore: str = DEFAULT_IGNORE) -> int:
    entries = snapshot(db, watch, ignore, key)
    meta = {
        "version": FORMAT_VERSION,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "hmac": bool(key),
        "watch": watch,
        "ignore": ignore,
    }
    document = {"meta": meta, "entries": entries, "signature": _sign(meta, entries, key) if key else None}
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return len(entries)


def check(path: str | Path, db: Db, key: bytes | None = None) -> list[Finding]:
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
        meta, stored = document["meta"], document["entries"]
    except (OSError, ValueError, KeyError) as err:
        return [Finding("BASE-UNREADABLE", Severity.HIGH, "Baseline file cannot be read", clean(err),
                        "Re-create it with `cacti-shield baseline create` from a known-good state.")]

    if meta.get("hmac"):
        if not key:
            return [Finding("BASE-NO-KEY", Severity.HIGH, "Baseline is signed but no key was supplied",
                            "Set CACTI_SHIELD_HMAC_KEY to verify it.")]
        expected = _sign(meta, stored, key)
        if not hmac.compare_digest(expected, str(document.get("signature") or "")):
            return [Finding("BASE-TAMPERED", Severity.CRITICAL, "Baseline signature does not verify",
                            "The baseline was modified, or the key is wrong. Do not trust this comparison.",
                            "Restore the baseline from backup and check who can write to it.")]
    elif key:
        key = None  # plain baseline: compare with plain hashes

    current = snapshot(db, meta.get("watch", DEFAULT_WATCH), meta.get("ignore", DEFAULT_IGNORE), key)
    changed = sorted(n for n in stored if n in current and stored[n] != current[n])
    added = sorted(n for n in current if n not in stored)
    removed = sorted(n for n in stored if n not in current)

    findings: list[Finding] = []
    if changed:
        findings.append(Finding(
            "BASE-CHANGED", Severity.HIGH, f"{len(changed)} watched setting(s) changed since the baseline",
            "Poller and path settings drive command execution. Confirm each change was intentional.",
            "Compare against change tickets; if unexplained, treat as an incident.",
            {"settings": [clean(n, 60) for n in changed[:20]]}))
    if added or removed:
        findings.append(Finding(
            "BASE-MEMBERSHIP", Severity.MEDIUM, "Watched settings were added or removed",
            f"added={len(added)} removed={len(removed)}",
            "Review the list; re-baseline after verified upgrades.",
            {"added": [clean(n, 60) for n in added[:20]], "removed": [clean(n, 60) for n in removed[:20]]}))
    if not findings:
        findings.append(Finding("BASE-OK", Severity.INFO,
                                f"All {len(stored)} watched settings match the baseline"))
    return findings
