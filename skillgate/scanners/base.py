"""Scanner base class and file helpers."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

from ..config import Settings
from ..hashing import iter_tree
from ..models import Finding, ScannerResult

TEXT_EXT = {
    ".md", ".markdown", ".txt", ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl", ".php",
    ".lua", ".go", ".rs", ".java", ".kt", ".swift", ".c", ".h", ".cpp", ".json", ".yaml",
    ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".xml", ".html", ".htm", ".css",
    ".csv", ".sql", ".r", ".applescript", ".scpt", ".command", ".tool", ".plist", ".lock",
    ".mdc", ".rst", ".ipynb", ".vue", ".svelte",
}
CODE_EXT = {
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh",
    ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl", ".php", ".lua", ".go", ".rs",
    ".java", ".kt", ".swift", ".c", ".cpp", ".applescript", ".command", ".tool", ".vue",
}
DOC_EXT = {".md", ".markdown", ".txt", ".mdc", ".rst", ".html", ".htm"}
EXTENSIONLESS_TEXT = {"makefile", "dockerfile", "license", "readme", "procfile", "gemfile",
                      "rakefile", "justfile", "requirements"}


@dataclass
class ScanContext:
    skill_dir: Path
    settings: Settings
    source_notes: list = field(default_factory=list)
    work_dir: Optional[Path] = None  # private temp dir for scanner outputs


def is_text_file(path: Path, sniff: bool = True) -> bool:
    ext = path.suffix.lower()
    if ext in TEXT_EXT or path.name.lower() in EXTENSIONLESS_TEXT:
        return True
    if not sniff:
        return False
    try:
        with open(path, "rb") as fh:
            chunk = fh.read(4096)
    except OSError:
        return False
    if not chunk:
        return True
    if b"\x00" in chunk:
        return False
    try:
        chunk.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def iter_text_files(root: Path, max_bytes: int) -> Iterator[tuple]:
    """Yield (relpath, abs_path, text) for each readable text file (no symlinks)."""
    for rel, kind, p in iter_tree(root):
        if kind != "file":
            continue
        try:
            if p.stat().st_size > max_bytes or not is_text_file(p):
                continue
            yield rel, p, p.read_text("utf-8", errors="replace")
        except OSError:
            continue


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


class Scanner:
    name = "base"
    external = False

    def available(self, ctx: ScanContext) -> tuple:
        return True, None  # (available, version)

    def scan(self, ctx: ScanContext) -> list:  # -> list[Finding]
        raise NotImplementedError

    def run(self, ctx: ScanContext) -> ScannerResult:
        t0 = time.time()
        try:
            ok, version = self.available(ctx)
        except Exception as e:  # pragma: no cover
            ok, version = False, None
            msg = f"availability check failed: {e}"
            return ScannerResult(self.name, "unavailable", None, [], msg, time.time() - t0)
        if not ok:
            return ScannerResult(self.name, "unavailable", None, [],
                                 version or "tool not installed", time.time() - t0)
        try:
            findings = self.scan(ctx)
            return ScannerResult(self.name, "ok", version, findings, "", time.time() - t0)
        except Exception as e:
            return ScannerResult(self.name, "error", version, [], f"{type(e).__name__}: {e}",
                                 time.time() - t0)


def mk(rule_id, title, severity, category, scanner, file=None, line=None, evidence=None,
       description="", blocking=False) -> Finding:
    return Finding(rule_id=rule_id, title=title, severity=severity, category=category,
                   scanner=scanner, file=file, line=line, evidence=evidence,
                   description=description, blocking=blocking)
