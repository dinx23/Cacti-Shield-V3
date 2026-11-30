from __future__ import annotations

import json
import re
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"


def load_advisories(path: str | Path | None = None) -> list[dict]:
    """Load the advisory feed. Update data/advisories.json (or pass your own file)
    as soon as a fixed release or CVE is published."""
    target = Path(path) if path else DATA_DIR / "advisories.json"
    with target.open(encoding="utf-8") as handle:
        return json.load(handle).get("advisories", [])


def parse_version(text: str | None) -> tuple[int, ...] | None:
    match = re.match(r"\s*(\d+(?:\.\d+)*)", text or "")
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _pad(a: tuple[int, ...], b: tuple[int, ...]):
    size = max(len(a), len(b))
    return a + (0,) * (size - len(a)), b + (0,) * (size - len(b))


_OPS = {
    "<=": lambda a, b: a <= b,
    ">=": lambda a, b: a >= b,
    "==": lambda a, b: a == b,
    "<": lambda a, b: a < b,
    ">": lambda a, b: a > b,
}


def version_matches(version: str | None, spec: str) -> bool:
    """True if `version` satisfies a spec such as '<=1.2.31'. Unknown versions never match."""
    match = re.fullmatch(r"\s*(<=|>=|==|<|>)\s*(\S+)\s*", spec)
    if not match:
        raise ValueError(f"bad version spec: {spec!r}")
    have = parse_version(version)
    want = parse_version(match.group(2))
    if have is None or want is None:
        return False
    have, want = _pad(have, want)
    return _OPS[match.group(1)](have, want)


def is_affected(version: str | None, advisory: dict) -> bool:
    return any(version_matches(version, spec) for spec in advisory.get("affected", []))
