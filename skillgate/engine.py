"""Scan orchestration: runs all scanners against a quarantined snapshot and
builds the report dictionary."""
from __future__ import annotations

import datetime as dt
import platform
import tempfile
import uuid
from pathlib import Path

from . import __version__
from .config import Settings
from .hashing import manifest, tree_hash
from .scanners.base import ScanContext
from .scanners.dependencies import DependencyScanner
from .scanners.external import (CiscoSkillScanner, ClamAVScanner, GitleaksScanner, SemgrepScanner,
                                SkillSpectorScanner, YaraScanner)
from .scanners.manifest import ManifestScanner, parse_frontmatter
from .scanners.obfuscation import ObfuscationScanner
from .scanners.patterns import PatternScanner
from .scanners.prompt_injection import PromptInjectionScanner
from .scanners.python_ast import PythonAstScanner
from .scoring import correlate, decision, dedupe, score

MANDATORY = {"builtin-patterns", "builtin-prompt-injection", "builtin-manifest", "builtin-python-ast",
             "builtin-obfuscation", "builtin-dependencies"}

RECOMMENDATIONS = {
    "credential-access": "Do not install. Check why the skill needs credentials; legitimate skills ask the user to "
                         "provide keys explicitly instead of reading key stores.",
    "exfiltration": "Do not install. Identify the destination host and what data would be sent.",
    "prompt-injection": "Read the flagged passages in SKILL.md manually; instruction overrides are never legitimate.",
    "code-execution": "Review each flagged command/script manually; prefer skills that only use explicit, "
                      "reviewable commands.",
    "obfuscation": "Decode the flagged blobs manually (do not execute) and re-scan the decoded content.",
    "dependency": "Pin dependencies to exact versions from the official registry; avoid git/URL dependencies.",
    "install-script": "Install scripts are never executed by skillgate. Review before running anything manually.",
    "permissions": "Remove pre-approved tools/hooks from the skill frontmatter or restrict them.",
    "malware": "Do not install. Keep in quarantine and report the source.",
    "secret": "Rotate the leaked credential and remove it from the skill.",
    "filesystem": "Check which paths the skill touches; restrict to the project directory.",
    "network": "Verify every network destination; prefer skills without network access.",
}


def default_scanners():
    return [PatternScanner(), PromptInjectionScanner(), ManifestScanner(), PythonAstScanner(),
            ObfuscationScanner(), DependencyScanner(), YaraScanner(), SemgrepScanner(), GitleaksScanner(),
            CiscoSkillScanner(), SkillSpectorScanner(), ClamAVScanner()]


def skill_name(skill_dir: Path) -> str:
    for n in ("SKILL.md", "skill.md"):
        p = skill_dir / n
        if p.is_file():
            fm, _ = parse_frontmatter(p.read_text("utf-8", errors="replace"))
            if fm and fm.get("name"):
                return str(fm["name"])[:64]
    return skill_dir.name


def scan_dir(skill_dir: Path, settings: Settings, origin: dict, source_notes=None, scanners=None) -> dict:
    skill_dir = Path(skill_dir)
    settings.ensure_dirs()
    with tempfile.TemporaryDirectory(prefix="scan-", dir=settings.staging_dir) as work:
        ctx = ScanContext(skill_dir=skill_dir, settings=settings, source_notes=source_notes or [],
                          work_dir=Path(work))
        results = [s.run(ctx) for s in (scanners or default_scanners())]
    findings = []
    for r in results:
        findings.extend(r.findings)
    findings = dedupe(findings)
    findings += correlate(findings)
    sc = score(findings)
    failed_mandatory = [r.name for r in results if r.name in MANDATORY and r.status != "ok"]
    complete = not failed_mandatory
    not_performed = []
    for r in results:
        if r.status != "ok":
            not_performed.append({"check": r.name, "status": r.status, "reason": r.message})
    not_performed += [
        {"check": "dynamic analysis / execution sandbox", "status": "not supported",
         "reason": "By design skills are never executed; runtime behaviour is not observed."},
        {"check": "LLM semantic analysis", "status": "disabled",
         "reason": "Disabled to avoid sending skill contents to external AI services."},
        {"check": "VirusTotal / cloud reputation", "status": "disabled",
         "reason": "Uploads/hash lookups to third parties require explicit user consent."},
    ]
    if not settings.osv_online:
        not_performed.append({"check": "OSV known-vulnerability lookup", "status": "disabled",
                              "reason": "Offline mode. Enable with --osv (sends package names+versions to api.osv.dev)."})
    dec = decision(sc["risk_class"], sc["blocking_findings"], complete)
    if not complete:
        sc["reasons"].append("Scan incomplete – mandatory built-in scanner(s) failed: "
                             + ", ".join(failed_mandatory) + ". Fail-closed: BLOCK.")
    cats = sorted({f.category for f in findings if f.severity in ("medium", "high", "critical")})
    recs = [RECOMMENDATIONS[c] for c in cats if c in RECOMMENDATIONS]
    if dec == "ALLOW":
        recs.append("No significant issues detected. This is not a guarantee of safety – review SKILL.md "
                    "yourself before relying on the skill.")
    man = manifest(skill_dir)
    sev_counts = {s: sum(1 for f in findings if f.severity == s) for s in ("critical", "high", "medium", "low", "info")}
    return {
        "schema": "skillgate-report/1",
        "report_id": dt.datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6],
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "skillgate_version": __version__,
        "host": {"os": platform.platform(), "machine": platform.machine()},
        "skill": {"name": skill_name(skill_dir), "path_scanned": str(skill_dir), **origin},
        "sha256": tree_hash(skill_dir),
        "files": man,
        "file_count": len(man),
        "risk": {**sc, "decision": dec, "complete": complete, "severity_counts": sev_counts},
        "findings": [f.to_dict() for f in sorted(findings, key=lambda f: (-["info", "low", "medium", "high", "critical"].index(f.severity), f.file or "", f.line or 0))],
        "affected_files": sorted({f.file for f in findings if f.file and f.severity != "info"}),
        "scanners": [r.to_dict() | {"findings": None} for r in results],
        "not_performed": not_performed,
        "recommendations": recs,
        "disclaimer": "A scan without findings is not a guarantee that the skill is safe. Static analysis can be "
                      "evaded; always review instructions you install.",
    }
