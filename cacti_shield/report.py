from __future__ import annotations

import json

from .models import Finding, Severity, grade, score


def _ordered(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity, f.id))


def render(findings: list[Finding], fmt: str = "text") -> str:
    ordered = _ordered(findings)
    points = score(findings)
    if fmt == "json":
        return json.dumps(
            {"score": points, "grade": grade(points), "findings": [f.to_dict() for f in ordered]},
            indent=2,
        )
    if fmt == "markdown":
        out = [f"# Cacti Shield report", "", f"**Security score: {points}/100 (grade {grade(points)})**", ""]
        for f in ordered:
            out.append(f"## [{f.severity.name}] {f.title}  \n`{f.id}`")
            if f.detail:
                out.append(f"\n{f.detail}")
            if f.remediation:
                out.append(f"\n**Fix:** {f.remediation}")
            out.append("")
        return "\n".join(out)
    if fmt != "text":
        raise ValueError(f"unknown format {fmt!r}")
    out = [f"Cacti Shield report - security score {points}/100 (grade {grade(points)})", ""]
    for f in ordered:
        out.append(f"[{f.severity.name:<8}] {f.id}: {f.title}")
        if f.detail and f.severity > Severity.INFO:
            out.append(f"           {f.detail}")
        if f.remediation:
            out.append(f"           fix: {f.remediation}")
    return "\n".join(out)
