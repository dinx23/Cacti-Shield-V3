"""Access-log detection for attacks against Cacti (nginx/Apache combined format).

Rules
  LS001  non-numeric (or injection-like) value in a numeric parameter
  LS002  profile/settings write without a session cookie (needs the optional has_session= log field)
  LS003  SQL injection fragments in the query string
  LS004  command-injection fragments in the query string
  LS005  profile write followed by a realtime-poller request from the same IP (attack-chain shape)
  LS006  path traversal / file inclusion indicators

Blind spot: access logs do not contain POST bodies. Pair this with the ModSecurity rules in
configs/modsecurity for body inspection.
"""

from __future__ import annotations

import gzip
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Iterator
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from .models import Finding, Severity
from .patterns import (
    QUOTE_OR_META_RE,
    SHELL_CMD_RE,
    SQLISH_RE,
    TRAVERSAL_RE,
    clean,
    is_int_like,
    is_numeric_name,
)

LINE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<target>\S+)(?: [^"]*)?" '
    r"(?P<status>\d{3}) (?P<size>\S+)(?P<rest>.*)$"
)
SESSION_RE = re.compile(r"\bhas_session=([01])\b")


@dataclass
class Entry:
    ip: str
    ts: datetime
    method: str
    target: str
    status: int
    has_session: bool | None


@dataclass
class LogScanConfig:
    profile_endpoints: tuple[str, ...] = ("auth_profile.php", "graph_settings.php")
    realtime_endpoints: tuple[str, ...] = ("graph_realtime.php", "poller_realtime.php")
    window_seconds: int = 120


def parse_line(line: str) -> Entry | None:
    match = LINE_RE.match(line.strip())
    if not match:
        return None
    try:
        ts = datetime.strptime(match["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    session = SESSION_RE.search(match["rest"])
    return Entry(
        ip=match["ip"],
        ts=ts,
        method=match["method"],
        target=match["target"],
        status=int(match["status"]),
        has_session=None if session is None else session.group(1) == "1",
    )


def read_lines(path: str) -> Iterator[str]:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        yield from handle


def _decode(text: str) -> str:
    return unquote_plus(unquote_plus(text))  # twice: catches double-encoded probes


@dataclass
class _Hit:
    severity: Severity
    title: str
    remediation: str
    count: int = 0
    first: datetime | None = None
    last: datetime | None = None
    samples: list[str] = field(default_factory=list)


class _Aggregator:
    def __init__(self) -> None:
        self.hits: dict[tuple[str, str], _Hit] = {}

    def add(self, rule: str, severity: Severity, title: str, remediation: str, entry: Entry, sample: str):
        hit = self.hits.setdefault((rule, entry.ip), _Hit(severity, title, remediation))
        hit.severity = max(hit.severity, severity)
        hit.count += 1
        hit.first = entry.ts if hit.first is None else min(hit.first, entry.ts)
        hit.last = entry.ts if hit.last is None else max(hit.last, entry.ts)
        if len(hit.samples) < 3:
            hit.samples.append(clean(sample))

    def findings(self) -> list[Finding]:
        out = []
        for (rule, ip), hit in sorted(self.hits.items(), key=lambda kv: (-kv[1].severity, kv[0])):
            out.append(
                Finding(
                    rule,
                    hit.severity,
                    f"{hit.title} (source {clean(ip, 64)})",
                    f"{hit.count} request(s) between {hit.first.isoformat()} and {hit.last.isoformat()}",
                    hit.remediation,
                    {"ip": clean(ip, 64), "count": hit.count, "samples": hit.samples},
                )
            )
        return out


def analyze(entries: Iterable[Entry], config: LogScanConfig | None = None) -> list[Finding]:
    cfg = config or LogScanConfig()
    agg = _Aggregator()
    profile_writes: dict[str, list[datetime]] = defaultdict(list)

    for entry in sorted(entries, key=lambda e: e.ts):
        split = urlsplit(entry.target)
        path = _decode(split.path).lower()
        query = _decode(split.query)
        params = [(_decode(k), _decode(v)) for k, v in parse_qsl(split.query, keep_blank_values=True)]
        is_profile = any(ep in path for ep in cfg.profile_endpoints)
        is_realtime = any(ep in path for ep in cfg.realtime_endpoints)
        is_write = entry.method == "POST" or "action=save" in query.lower()

        numeric_hit = False
        for name, value in params:
            if is_numeric_name(name) and not is_int_like(value):
                injected = bool(QUOTE_OR_META_RE.search(value) or SQLISH_RE.search(value))
                numeric_hit = True
                agg.add(
                    "LS001",
                    Severity.HIGH if injected else Severity.MEDIUM,
                    "Non-numeric value in numeric parameter",
                    "Block at the proxy (nginx/ModSecurity numeric rules) and review the source IP.",
                    entry,
                    f"{entry.method} {name}={value}",
                )
        if is_profile and is_write and entry.has_session is False:
            agg.add(
                "LS002",
                Severity.HIGH,
                "Profile/settings write without a session cookie",
                "Require a session at the proxy for profile endpoints; disable guest access.",
                entry,
                f"{entry.method} {entry.target}",
            )
        if not numeric_hit and SQLISH_RE.search(query):
            agg.add(
                "LS003",
                Severity.MEDIUM,
                "SQL injection fragments in request",
                "Enable the ModSecurity rules and review whether the request reached PHP.",
                entry,
                f"{entry.method} {entry.target}",
            )
        if SHELL_CMD_RE.search(query):
            agg.add(
                "LS004",
                Severity.MEDIUM,
                "Command injection fragments in request",
                "Review the source IP and check process-spawn alerts (Falco/auditd) on the host.",
                entry,
                f"{entry.method} {entry.target}",
            )
        if TRAVERSAL_RE.search(path + "?" + query):
            agg.add(
                "LS006",
                Severity.MEDIUM,
                "Path traversal / file inclusion indicators",
                "Confirm Cacti is on the fixed release for file-inclusion CVEs and block the source.",
                entry,
                f"{entry.method} {entry.target}",
            )

        if is_profile and is_write:
            profile_writes[entry.ip].append(entry.ts)
        if is_realtime:
            recent = [
                t for t in profile_writes.get(entry.ip, [])
                if 0 <= (entry.ts - t).total_seconds() <= cfg.window_seconds
            ]
            if recent:
                agg.add(
                    "LS005",
                    Severity.CRITICAL,
                    "Profile write followed by realtime-poller request",
                    "Matches the shape of the 4HTTP2SHELL chain. Isolate the host, check poller/path "
                    "settings against the baseline and follow docs/INCIDENT_RESPONSE.md.",
                    entry,
                    f"{entry.method} {entry.target}",
                )
    return agg.findings()


def scan_lines(lines: Iterable[str], config: LogScanConfig | None = None) -> tuple[list[Finding], dict]:
    entries, skipped = [], 0
    for line in lines:
        if not line.strip():
            continue
        entry = parse_line(line)
        if entry is None:
            skipped += 1
        else:
            entries.append(entry)
    return analyze(entries, config), {"parsed": len(entries), "skipped": skipped}
