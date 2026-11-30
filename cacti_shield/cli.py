from __future__ import annotations

import argparse
import os
import sys

from . import __version__, alerts, baseline, report
from .advisories import load_advisories
from .db import connect
from .dbaudit import run_db_audit
from .logscan import LogScanConfig, read_lines, scan_lines
from .models import Finding, Severity, worst
from .probe import probe
from .render import render_nginx

DB_ENV = "CACTI_SHIELD_DB_URL"
KEY_ENV = "CACTI_SHIELD_HMAC_KEY"


def _key() -> bytes | None:
    value = os.environ.get(KEY_ENV)
    return value.encode() if value else None


def _db(args):
    url = args.db_url or os.environ.get(DB_ENV)
    if not url:
        raise SystemExit(f"error: give --db-url or set {DB_ENV} (prefer the env var so the password stays out of ps)")
    return connect(url)


def _deliver(findings: list[Finding], args) -> int:
    print(report.render(findings, args.format))
    minimum = Severity.parse(args.min_severity)
    if getattr(args, "alerts_jsonl", None):
        alerts.write_jsonl(findings, args.alerts_jsonl, minimum)
    if getattr(args, "syslog", False):
        alerts.send_syslog(findings, minimum)
    if getattr(args, "webhook", None):
        alerts.post_webhook(findings, args.webhook, max(minimum, Severity.HIGH))
    top = worst(findings)
    if top >= Severity.parse(args.fail_on):
        return 2 if top == Severity.CRITICAL else 1
    return 0


def _add_output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--min-severity", default="medium", help="lowest severity sent to alert sinks")
    parser.add_argument("--fail-on", default="high", help="exit non-zero at/above this severity")
    parser.add_argument("--alerts-jsonl", metavar="FILE", help="append findings as JSON lines")
    parser.add_argument("--syslog", action="store_true", help="send findings to local syslog")
    parser.add_argument("--webhook", metavar="URL", help="POST high+ findings as JSON (Slack-style 'text')")


def cmd_audit(args) -> int:
    if not (args.url or args.db_url or os.environ.get(DB_ENV) or args.baseline):
        raise SystemExit("error: nothing to audit. Give --url and/or --db-url (and optionally --baseline)")
    findings: list[Finding] = []
    advisories = load_advisories(args.advisories)
    if args.url:
        findings += probe(args.url, untrusted_vantage=args.untrusted_vantage, advisories=advisories)
    if args.db_url or os.environ.get(DB_ENV) or args.baseline:
        db = _db(args)
        try:
            findings += run_db_audit(db)
            if args.baseline:
                findings += baseline.check(args.baseline, db, _key())
        finally:
            db.close()
    return _deliver(findings, args)


def cmd_baseline(args) -> int:
    db = _db(args)
    try:
        if args.action == "create":
            count = baseline.create(args.file, db, _key())
            mode = "signed with HMAC" if _key() else f"UNSIGNED (set {KEY_ENV} to sign it)"
            print(f"baseline written to {args.file}: {count} settings, {mode}")
            return 0
        findings = baseline.check(args.file, db, _key())
    finally:
        db.close()
    return _deliver(findings, args)


def cmd_scan_logs(args) -> int:
    config = LogScanConfig(window_seconds=args.window)
    findings: list[Finding] = []
    parsed = skipped = 0
    for path in args.files:
        try:
            result, stats = scan_lines(read_lines(path), config)
        except OSError as err:
            raise SystemExit(f"error: cannot read {path}: {err}")
        findings += result
        parsed += stats["parsed"]
        skipped += stats["skipped"]
    print(f"scanned {parsed} log lines ({skipped} unparseable)", file=sys.stderr)
    if not findings:
        findings.append(Finding("LOG-OK", Severity.INFO, "No Cacti attack patterns found in the logs"))
    return _deliver(findings, args)


def cmd_render_nginx(args) -> int:
    text = render_nginx(args.server_name, args.allow, args.upstream, args.tls_cert, args.tls_key)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text)
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


def cmd_advisories(args) -> int:
    for item in load_advisories(args.advisories):
        fixed = item.get("fixed") or "none yet"
        print(f"{item['id']}  affected {', '.join(item['affected'])}  fixed: {fixed}\n  {item['title']}\n  {item.get('status', '')}\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cacti-shield", description=__doc__ or "Defensive tooling for Cacti")
    parser.add_argument("--version", action="version", version=f"cacti-shield {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="probe the web UI and/or audit the database")
    audit.add_argument("--url", help="base URL, e.g. https://monitor.example.com/cacti")
    audit.add_argument("--db-url", help=f"sqlite:///path or mysql://user:pass@host/db (or env {DB_ENV})")
    audit.add_argument("--baseline", metavar="FILE", help="also compare watched settings to this baseline")
    audit.add_argument("--untrusted-vantage", action="store_true",
                       help="you are running from a network that must NOT reach Cacti")
    audit.add_argument("--advisories", metavar="FILE", help="custom advisory feed (JSON)")
    _add_output_args(audit)
    audit.set_defaults(func=cmd_audit)

    base = sub.add_parser("baseline", help="create or check a tamper-evident settings baseline")
    base.add_argument("action", choices=["create", "check"])
    base.add_argument("--file", required=True, metavar="FILE")
    base.add_argument("--db-url")
    _add_output_args(base)
    base.set_defaults(func=cmd_baseline)

    logs = sub.add_parser("scan-logs", help="scan nginx/Apache access logs (.gz ok)")
    logs.add_argument("files", nargs="+")
    logs.add_argument("--window", type=int, default=120, help="seconds between profile write and realtime hit")
    _add_output_args(logs)
    logs.set_defaults(func=cmd_scan_logs)

    nginx = sub.add_parser("render-nginx", help="generate the hardened nginx reverse-proxy config")
    nginx.add_argument("--server-name", required=True)
    nginx.add_argument("--allow", action="append", required=True, metavar="CIDR",
                       help="network allowed to reach the UI (repeatable)")
    nginx.add_argument("--upstream", default="127.0.0.1:8080", help="Cacti backend host:port")
    nginx.add_argument("--tls-cert", default="/etc/ssl/certs/cacti.pem")
    nginx.add_argument("--tls-key", default="/etc/ssl/private/cacti.key")
    nginx.add_argument("--out")
    nginx.set_defaults(func=cmd_render_nginx)

    adv = sub.add_parser("advisories", help="list tracked advisories")
    adv.add_argument("--advisories", metavar="FILE")
    adv.set_defaults(func=cmd_advisories)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, RuntimeError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 3
