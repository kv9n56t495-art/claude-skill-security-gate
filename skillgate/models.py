"""Core data model: findings, scanner results, reports."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

CATEGORIES = (
    "malware", "code-execution", "obfuscation", "credential-access", "exfiltration",
    "network", "prompt-injection", "permissions", "filesystem", "dependency",
    "install-script", "secret", "integrity", "other",
)


SECRET_TOKEN = (
    r"\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{30,}|\bsk-ant-[A-Za-z0-9_-]{20,}|\bsk-(?:proj-)?[A-Za-z0-9]{32,}|"
    r"\bxox[abpors]-[A-Za-z0-9-]{10,}|\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bglpat-[A-Za-z0-9_-]{20}")


def redact(text: str) -> str:
    """Reports must never repeat a token that some scanner found."""
    return re.sub(SECRET_TOKEN, lambda m: m.group()[:4] + "****", text, flags=re.IGNORECASE)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    scanner: str
    file: Optional[str] = None
    line: Optional[int] = None
    evidence: Optional[str] = None
    description: str = ""
    blocking: bool = False  # forces a BLOCK regardless of total score

    def __post_init__(self) -> None:
        if self.severity not in SEV_RANK:
            self.severity = "medium"
        self.description = redact(self.description or "")
        self.evidence = redact(self.evidence) if self.evidence else self.evidence
        if self.evidence and len(self.evidence) > 240:
            self.evidence = self.evidence[:237] + "..."

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScannerResult:
    name: str
    status: str  # "ok" | "skipped" | "error" | "unavailable"
    version: Optional[str] = None
    findings: list = field(default_factory=list)
    message: str = ""
    duration_s: float = 0.0

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [f.to_dict() if isinstance(f, Finding) else f for f in self.findings]
        d["finding_count"] = len(self.findings)
        return d
