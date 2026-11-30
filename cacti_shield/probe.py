"""Black-box exposure probe.

Only sends harmless unauthenticated GET requests (the same thing a browser does):
it never submits settings, never sends injection strings and never attempts to
run commands. It answers: is the UI reachable, is guest access open, which
version is running, and which known advisories apply?
"""

from __future__ import annotations

import ipaddress
import re
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .advisories import is_affected, load_advisories
from .models import Finding, Severity
from .patterns import clean

_USER_AGENT = "cacti-shield/0.1 (defensive self-audit)"
_VERSION_RE = re.compile(r"Version\s+(\d+\.\d+\.\d+[a-z]?)", re.I)
_LOGIN_MARKERS = ("login_username", "login_password")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # surface 3xx instead of following
        return None


def _get(url: str, timeout: float, max_bytes: int = 262144):
    # Proxy env vars are ignored on purpose: the probe must see what a direct client sees.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.headers, response.read(max_bytes).decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        try:
            body = err.read(max_bytes).decode("utf-8", "replace")
        except Exception:
            body = ""
        return err.code, err.headers, body


def _is_loopback(host: str) -> bool:
    if host in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def looks_like_login(body: str) -> bool:
    return any(marker in body for marker in _LOGIN_MARKERS)


def probe(
    base_url: str,
    *,
    timeout: float = 5.0,
    untrusted_vantage: bool = False,
    advisories: list[dict] | None = None,
) -> list[Finding]:
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("--url must look like https://host[/cacti]")
    base = base_url.rstrip("/")
    findings: list[Finding] = []

    try:
        status, headers, body = _get(base + "/index.php", timeout)
    except (urllib.error.URLError, OSError, TimeoutError) as err:
        findings.append(
            Finding(
                "PROBE-UNREACHABLE",
                Severity.INFO,
                "Cacti web interface not reachable from this vantage point",
                f"{clean(err)}. This is the desired result when probing from an untrusted network.",
            )
        )
        return findings

    is_cacti = "cacti" in body.lower()
    if not is_cacti:
        findings.append(
            Finding(
                "PROBE-NOT-CACTI",
                Severity.INFO,
                "No Cacti fingerprint on /index.php",
                "Check that --url includes the Cacti path (for example https://host/cacti).",
            )
        )
        return findings

    if untrusted_vantage:
        findings.append(
            Finding(
                "PROBE-EXPOSED",
                Severity.HIGH,
                "Cacti UI is reachable from an untrusted network",
                "A monitoring console should not be reachable from the internet or user networks.",
                "Restrict the UI to a VPN or management allow-list (see docs/HARDENING.md, render-nginx).",
            )
        )

    if parts.scheme == "http" and not _is_loopback(parts.hostname):
        findings.append(
            Finding(
                "PROBE-CLEARTEXT",
                Severity.MEDIUM,
                "Cacti is served over plain HTTP",
                "Sessions and credentials cross the network unencrypted.",
                "Terminate TLS in the reverse proxy and redirect HTTP to HTTPS.",
            )
        )

    version_match = _VERSION_RE.search(body)
    version = version_match.group(1) if version_match else None

    guest_status, _, guest_body = _get(base + "/graph_view.php", timeout)
    guest_open = (
        guest_status == 200
        and not looks_like_login(guest_body)
        and ("cacti" in guest_body.lower() or "graph" in guest_body.lower())
    )
    if guest_open:
        findings.append(
            Finding(
                "PROBE-GUEST-OPEN",
                Severity.CRITICAL,
                "Anonymous (guest) access to graph views is enabled",
                "An unauthenticated client can load /graph_view.php. This is the precondition for "
                "4HTTP2SHELL-style attacks.",
                "Disable the guest account and set the Guest User authentication setting to 'No User' "
                "(verify the exact menu for your version). Then restrict the UI to trusted networks.",
                {"url": base + "/graph_view.php", "http_status": guest_status},
            )
        )
    else:
        findings.append(
            Finding(
                "PROBE-GUEST-CLOSED",
                Severity.INFO,
                "Anonymous graph access was not observed",
                f"/graph_view.php answered HTTP {guest_status} without a usable guest view.",
            )
        )

    findings.append(
        Finding(
            "PROBE-VERSION",
            Severity.INFO,
            f"Detected Cacti version: {version or 'unknown (hidden)'}",
            "" if version else "Version hidden from anonymous visitors, which is good.",
        )
    )
    if version:
        for advisory in advisories if advisories is not None else load_advisories():
            if advisory.get("product") != "cacti" or not is_affected(version, advisory):
                continue
            fixed = advisory.get("fixed")
            if fixed:
                severity, fix = Severity.HIGH, f"Upgrade to Cacti {fixed} or later."
            elif advisory.get("requires") == "guest_access" and not guest_open:
                severity = Severity.MEDIUM
                fix = "No vendor fix yet. Keep guest access disabled and restrict the UI; re-run when a release ships."
            else:
                severity = Severity.HIGH
                fix = "No vendor fix yet. Apply the mitigations in docs/HARDENING.md."
            findings.append(
                Finding(
                    f"ADVISORY-{advisory['id']}",
                    severity,
                    f"Version {version} is affected by {advisory['id']}",
                    f"{advisory['title']} Status: {advisory.get('status', 'unknown')}",
                    fix,
                    {"references": advisory.get("references", [])},
                )
            )

    missing = [
        name
        for name in ("X-Content-Type-Options", "X-Frame-Options")
        if headers.get(name) is None
    ]
    if headers.get("Content-Security-Policy") is None:
        missing.append("Content-Security-Policy")
    leaks = [name for name in ("Server", "X-Powered-By") if re.search(r"\d", headers.get(name) or "")]
    if missing or leaks:
        detail = []
        if missing:
            detail.append("missing headers: " + ", ".join(missing))
        if leaks:
            detail.append("version disclosure in: " + ", ".join(leaks))
        findings.append(
            Finding(
                "PROBE-HEADERS",
                Severity.LOW,
                "Weak HTTP response headers",
                "; ".join(detail),
                "Add the headers in the nginx template and set server_tokens off / expose_php = Off.",
            )
        )
    return findings
