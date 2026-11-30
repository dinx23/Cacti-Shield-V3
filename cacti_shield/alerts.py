"""Alert sinks: JSON-lines file, syslog, and a generic JSON webhook."""

from __future__ import annotations

import json
import logging
import logging.handlers
import os
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .models import Finding, Severity


def _select(findings: list[Finding], minimum: Severity) -> list[Finding]:
    return [f for f in findings if f.severity >= minimum]


def write_jsonl(findings: list[Finding], path: str | Path, minimum: Severity = Severity.MEDIUM) -> int:
    chosen = _select(findings, minimum)
    if not chosen:
        return 0
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        for finding in chosen:
            handle.write(json.dumps({"ts": stamp, "tool": "cacti-shield", **finding.to_dict()}) + "\n")
    return len(chosen)


def send_syslog(findings: list[Finding], minimum: Severity = Severity.MEDIUM, address: str = "/dev/log") -> int:
    chosen = _select(findings, minimum)
    if not chosen:
        return 0
    logger = logging.getLogger("cacti-shield")
    logger.setLevel(logging.INFO)
    handler = logging.handlers.SysLogHandler(address=address)
    logger.addHandler(handler)
    try:
        for finding in chosen:
            logger.warning("%s %s %s", finding.severity.name, finding.id, finding.title)
    finally:
        logger.removeHandler(handler)
        handler.close()
    return len(chosen)


def post_webhook(findings: list[Finding], url: str, minimum: Severity = Severity.HIGH, timeout: float = 5.0) -> int:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("webhook URL must be http(s)")
    chosen = _select(findings, minimum)
    if not chosen:
        return 0
    lines = [f"[{f.severity.name}] {f.id}: {f.title}" for f in chosen[:10]]
    payload = {"text": "Cacti Shield alert\n" + "\n".join(lines), "findings": [f.to_dict() for f in chosen]}
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "cacti-shield/0.1"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout):
        pass
    return len(chosen)
