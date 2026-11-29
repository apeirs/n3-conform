"""Findings: one line each, with a level, a stable code and the evidence behind it."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

FAIL, WARN, INFO, PASS = "FAIL", "WARN", "INFO", "PASS"
LEVELS = (FAIL, WARN, INFO, PASS)


@dataclass
class Finding:
    level: str  # FAIL: breaks the standard or will FAULT; WARN: deviation callers can trip on; INFO: fact; PASS: checked OK
    area: str  # "standard", "manifest", "bytecode", "probe", "nef"
    code: str  # stable id, e.g. "nep17.method.safe"
    message: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        out = asdict(self)
        if not out["detail"]:
            del out["detail"]
        return out


def counts(findings: list[Finding]) -> dict[str, int]:
    return {lvl: sum(1 for f in findings if f.level == lvl) for lvl in LEVELS}


def verdict(findings: list[Finding]) -> str:
    c = counts(findings)
    if c[FAIL]:
        return "DOES NOT CONFORM"
    if c[WARN]:
        return "CONFORMS WITH WARNINGS"
    return "CONFORMS"
