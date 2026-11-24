"""Normalized finding and check-run records shared by every check and tool runner."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITIES = ["critical", "high", "medium", "low", "info"]
CONFIDENCES = ["confirmed", "likely", "possible"]


def clip(text: str, limit: int = 400) -> str:
    """Truncate untrusted text and neutralize markdown code fences before it reaches a report."""
    text = (text or "").replace("```", "'''").replace("\x00", "")
    return text if len(text) <= limit else text[:limit] + "...[truncated]"


@dataclass
class Finding:
    title: str
    severity: str  # one of SEVERITIES
    owasp: str | None  # "A01".."A10" or None
    target: str
    evidence: str
    recommendation: str
    source: str  # check or tool that produced it
    cwe: str | None = None
    confidence: str = "likely"  # confirmed = reproduced; likely/possible = unverified
    impact: str = ""  # "Could happen": the realistic bad day, in plain words
    verify: str = ""  # how a PERSON confirms the fix; the agent never tries it itself
    id: str = field(default="")

    def __post_init__(self) -> None:
        assert self.severity in SEVERITIES, self.severity
        assert self.confidence in CONFIDENCES, self.confidence
        self.evidence = clip(self.evidence)
        self.impact = clip(self.impact, 300)
        self.verify = clip(self.verify, 300)
        self.title = clip(self.title, 160)
        if not self.id:
            raw = f"{self.source}|{self.title}|{self.target}|{self.cwe}"
            self.id = hashlib.sha1(raw.encode()).hexdigest()[:10]

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CheckRun:
    """Record of one check/tool so the report can say what was (not) assessed."""

    name: str
    categories: list[str]
    status: str  # ran | skipped | error
    detail: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[str, Finding] = {}
    for f in findings:
        seen.setdefault(f.id, f)
    return list(seen.values())


def sort_key(f: Finding) -> tuple:
    return (SEVERITIES.index(f.severity), f.owasp or "Z", f.title)
