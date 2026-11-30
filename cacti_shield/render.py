"""Render the hardened nginx front-end from the packaged template."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

TEMPLATE = Path(__file__).parent / "data" / "nginx_cacti_shield.conf.tpl"
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_UPSTREAM_RE = re.compile(r"^[A-Za-z0-9.\-]{1,253}:\d{1,5}$")


def render_nginx(server_name: str, allow: list[str], upstream: str, tls_cert: str, tls_key: str) -> str:
    if not _HOST_RE.match(server_name):
        raise ValueError("invalid server name")
    if not _UPSTREAM_RE.match(upstream):
        raise ValueError("upstream must look like host:port")
    if not allow:
        raise ValueError("at least one --allow CIDR is required (an empty allow-list would lock everyone out)")
    networks = [str(ipaddress.ip_network(item, strict=False)) for item in allow]
    for path in (tls_cert, tls_key):
        if not re.match(r"^[\w./-]+$", path):
            raise ValueError(f"unsafe path: {path!r}")
    text = TEMPLATE.read_text(encoding="utf-8")
    replacements = {
        "{{SERVER_NAME}}": server_name,
        "{{ALLOW_BLOCK}}": "\n".join(f"    allow {net};" for net in networks),
        "{{UPSTREAM}}": upstream,
        "{{TLS_CERT}}": tls_cert,
        "{{TLS_KEY}}": tls_key,
    }
    for token, value in replacements.items():
        text = text.replace(token, value)
    return text
