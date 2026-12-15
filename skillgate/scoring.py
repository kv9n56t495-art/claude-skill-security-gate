"""Risk scoring.

score = min(100, Σ per-rule contributions)
  contribution of the n-th finding of the same rule id = weight(severity) * 0.5**(n-1)
  (repeated hits of one rule add diminishing weight; different rules add fully)

Class from score: 0-14 LOW, 15-34 MEDIUM, 35-59 HIGH, 60-100 CRITICAL.
Severity floors guarantee that a single serious finding is never averaged away:
  any critical finding -> class CRITICAL
  any high finding     -> at least HIGH
  any blocking finding -> class CRITICAL + decision BLOCK (regardless of score)
Correlation: credential access + network/exfiltration in the same file adds a
blocking critical finding.
Coverage: if a mandatory built-in scanner failed, the scan is incomplete and
the decision is BLOCK (fail closed).
"""
from __future__ import annotations

from collections import defaultdict

from .models import SEV_RANK, Finding

WEIGHTS = {"info": 0, "low": 3, "medium": 15, "high": 35, "critical": 60}
CLASSES = [(60, "CRITICAL"), (35, "HIGH"), (15, "MEDIUM"), (0, "LOW")]
CLASS_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def class_for(score: int) -> str:
    for thr, name in CLASSES:
        if score >= thr:
            return name
    return "LOW"


def correlate(findings: list) -> list:
    by_file = defaultdict(set)
    for f in findings:
        # only built-in scanners: their categories are precise (external tools label
        # e.g. an env dump as "exfiltration" even without any network sink)
        if f.file and f.scanner.startswith("builtin") and f.severity != "info":
            by_file[f.file].add(f.category)
    extra = []
    for file, cats in by_file.items():
        if "credential-access" in cats and ({"network", "exfiltration"} & cats):
            extra.append(Finding("CORR-CRED-NET", "Credential access combined with network transmission in one file",
                                 "critical", "exfiltration", "correlation", file=file, blocking=True,
                                 description="The same file reads credentials/secrets and talks to the network."))
        if "obfuscation" in cats and ("code-execution" in cats):
            extra.append(Finding("CORR-OBF-EXEC", "Obfuscation combined with code execution in one file",
                                 "high", "obfuscation", "correlation", file=file))
    return extra


def dedupe(findings: list) -> list:
    """Merge identical hits reported by several scanners (same file+line+category)."""
    seen = {}
    out = []
    for f in sorted(findings, key=lambda x: -SEV_RANK[x.severity]):
        key = (f.file, f.line, f.category, f.rule_id)
        if key in seen:
            continue
        seen[key] = f
        out.append(f)
    return out


def score(findings: list) -> dict:
    """Several scanners often report the same location; only the strongest finding
    per (file, line) counts fully, further ones at 25 % (consensus bonus)."""
    counts = defaultdict(int)
    seen_loc = set()
    total = 0.0
    for f in sorted(findings, key=lambda x: -WEIGHTS[x.severity]):
        counts[f.rule_id] += 1
        w = WEIGHTS[f.severity] * (0.5 ** (counts[f.rule_id] - 1))
        if f.file and f.line:
            loc = (f.file, f.line)
            if loc in seen_loc:
                w *= 0.25
            seen_loc.add(loc)
        total += w
    s = int(min(100, round(total)))
    cls = class_for(s)
    reasons = [f"Weighted score {s}/100 -> {cls} by score."]
    max_sev = max((SEV_RANK[f.severity] for f in findings), default=0)
    if max_sev >= SEV_RANK["critical"] and CLASS_RANK[cls] < CLASS_RANK["CRITICAL"]:
        cls = "CRITICAL"
        reasons.append("Raised to CRITICAL: at least one critical finding.")
    elif max_sev >= SEV_RANK["high"] and CLASS_RANK[cls] < CLASS_RANK["HIGH"]:
        cls = "HIGH"
        reasons.append("Raised to HIGH: at least one high-severity finding.")
    blockers = [f for f in findings if f.blocking]
    if blockers:
        cls = "CRITICAL"
        reasons.append(f"{len(blockers)} blocking finding(s) – installation is blocked regardless of score: "
                       + ", ".join(sorted({b.rule_id for b in blockers})[:8]))
    return {"score": s, "risk_class": cls, "reasons": reasons, "blocking_findings": len(blockers)}


def decision(risk_class: str, blocking: int, complete: bool) -> str:
    """ALLOW | WARN | REQUIRE_APPROVAL | BLOCK"""
    if not complete:
        return "BLOCK"
    if blocking or risk_class == "CRITICAL":
        return "BLOCK"
    if risk_class == "HIGH":
        return "REQUIRE_APPROVAL"  # blocked by default; only explicit human approval in a TTY
    if risk_class == "MEDIUM":
        return "WARN"
    return "ALLOW"
