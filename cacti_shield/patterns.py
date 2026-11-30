"""Shared detection patterns used by the database audit and the log scanner."""

from __future__ import annotations

import re

# Settings/parameters that should only ever hold integers (page sizes, row counts).
NUMERIC_NAMES = frozenset(
    {
        "num_rows",
        "rows",
        "graphs_per_page",
        "treeview_graphs_per_page",
        "default_rows",
        "page_size",
        "limit",
    }
)
_NUMERIC_NAME_RE = re.compile(r"(per_page|num_rows|rows|page_size|limit)$", re.I)
_INT_RE = re.compile(r"-?\d*")

# Characters that never belong in a numeric value and are typical of injection probes.
QUOTE_OR_META_RE = re.compile(r"""['"`;\\]""")

# Common SQL injection fragments. Deliberately generic: this is a detector, not a payload list.
SQLISH_RE = re.compile(
    r"(\bunion\b[\s+/*]*\bselect\b"
    r"|\bsleep\s*\("
    r"|\bbenchmark\s*\("
    r"|information_schema"
    r"|--(\s|$)"
    r"|/\*"
    r"|;\s*(update|insert|delete|drop|select)\b"
    r"|'\s*(or|and)\b"
    r"|\bselect\b.+\bfrom\b)",
    re.I,
)

# Shell metacharacters that should not appear in path/binary style settings.
SHELL_META_RE = re.compile(r"[;|&`$<>\r\n]")

# Command-injection style fragments inside request parameters.
SHELL_CMD_RE = re.compile(
    r"(\$\(|`|\|\s*\w|;\s*(sh|bash|nc|ncat|curl|wget|cat|id|whoami|python3?|perl)\b|&&)",
    re.I,
)

TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|/etc/passwd|php://|file://)", re.I)

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def is_numeric_name(name: str) -> bool:
    lowered = name.strip().lower()
    return lowered in NUMERIC_NAMES or bool(_NUMERIC_NAME_RE.search(lowered))


def is_int_like(value: str) -> bool:
    return _INT_RE.fullmatch(value.strip()) is not None


def clean(text: str, limit: int = 200) -> str:
    """Make untrusted text safe to print or log (no control chars, bounded length)."""
    return _CONTROL_RE.sub("?", str(text))[:limit]
