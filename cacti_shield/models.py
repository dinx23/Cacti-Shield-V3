from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Iterable


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, name: str) -> "Severity":
        try:
            return cls[name.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {name!r} (use one of: {valid})") from exc


@dataclass
class Finding:
    id: str
    severity: Severity
    title: str
    detail: str = ""
    remediation: str = ""
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.name
        return data


_PENALTY = {
    Severity.INFO: 0,
    Severity.LOW: 2,
    Severity.MEDIUM: 8,
    Severity.HIGH: 20,
    Severity.CRITICAL: 40,
}


def worst(findings: Iterable[Finding]) -> Severity:
    return max((f.severity for f in findings), default=Severity.INFO)


def score(findings: Iterable[Finding]) -> int:
    """0-100 hardening score. Each finding subtracts a severity-based penalty."""
    total = 100 - sum(_PENALTY[f.severity] for f in findings)
    return max(0, total)


def grade(value: int) -> str:
    for threshold, letter in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if value >= threshold:
            return letter
    return "F"
