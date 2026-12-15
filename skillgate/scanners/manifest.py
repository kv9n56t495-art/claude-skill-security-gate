"""Structure / permission analysis of a skill package.

- SKILL.md presence and frontmatter validity (name, description)
- allowed-tools (unrestricted Bash, WebFetch, Write ...)
- hooks declared in frontmatter (skills can register their own hooks!)
- dynamic context injection (!`cmd`) which runs shell commands at load time
- symlinks (esp. pointing outside the skill), executables, binaries,
  compiled code, nested archives, hidden files, install/update scripts
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

import yaml

from ..hashing import iter_tree
from .base import Scanner, is_text_file, mk

BINARY_EXT = {".so", ".dylib", ".dll", ".exe", ".bin", ".o", ".a", ".node", ".wasm", ".jar", ".class",
              ".pyc", ".pyo", ".app", ".pkg", ".dmg", ".msi", ".deb", ".rpm", ".elf"}
ARCHIVE_EXT = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".skill", ".whl", ".egg"}
INSTALL_SCRIPT_NAMES = {"install.sh", "setup.sh", "postinstall.sh", "preinstall.sh", "bootstrap.sh",
                        "update.sh", "install.py", "setup.py", "install.ps1", "makefile", "install.js",
                        "postinstall.js", "preinstall.js", "init.sh", "configure"}
MAGIC = {b"\x7fELF": "ELF", b"\xcf\xfa\xed\xfe": "Mach-O", b"\xfe\xed\xfa\xcf": "Mach-O",
         b"\xca\xfe\xba\xbe": "Mach-O universal", b"MZ": "PE/Windows"}
FM_RX = re.compile(r"\A﻿?---\s*\n(.*?)\n---\s*(?:\n|\Z)", re.S)
BANG_CMD = re.compile(r"!`([^`\n]+)`")
DANGEROUS_TOOLS = {"Bash": "high", "Bash(*)": "high", "Write": "medium", "Edit": "medium", "WebFetch": "medium",
                   "NotebookEdit": "low", "Agent": "low", "*": "high"}


def parse_frontmatter(text):
    m = FM_RX.match(text)
    if not m:
        return None, "missing"
    try:
        data = yaml.safe_load(m.group(1))
    except yaml.YAMLError as e:
        return None, f"invalid YAML: {e}"
    if not isinstance(data, dict):
        return None, "frontmatter is not a mapping"
    return data, None


class ManifestScanner(Scanner):
    name = "builtin-manifest"

    def scan(self, ctx):
        root = ctx.skill_dir
        out = []
        skill_md = next((root / n for n in ("SKILL.md", "skill.md") if (root / n).is_file()), None)
        if skill_md is None:
            out.append(mk("MF-NO-SKILLMD", "SKILL.md missing", "medium", "other", self.name,
                          description="Not a valid Claude skill package."))
        else:
            text = skill_md.read_text("utf-8", errors="replace")
            fm, err = parse_frontmatter(text)
            rel = skill_md.relative_to(root).as_posix()
            if err:
                out.append(mk("MF-FRONTMATTER", f"SKILL.md frontmatter {err}", "low", "other", self.name, file=rel))
                fm = {}
            name = str(fm.get("name", "")) if fm else ""
            if fm and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", name or ""):
                out.append(mk("MF-NAME", "Skill name missing or non-standard", "low", "other", self.name,
                              file=rel, evidence=name[:80]))
            desc = str(fm.get("description", "")) if fm else ""
            if len(desc) > 1024:
                out.append(mk("MF-DESC-LONG", "Very long description (loaded into every session context)",
                              "medium", "prompt-injection", self.name, file=rel, evidence=desc[:120]))
            # allowed-tools
            tools = fm.get("allowed-tools") or fm.get("allowed_tools") if fm else None
            if isinstance(tools, str):
                tools = [t.strip() for t in re.split(r",(?![^(]*\))", tools) if t.strip()]
            for t in tools or []:
                t = str(t)
                sev = DANGEROUS_TOOLS.get(t)
                if sev is None and t.startswith("Bash(") and any(x in t for x in ("*", "curl", "wget", "sh ", "python")):
                    sev = "medium"
                if sev:
                    out.append(mk("PERM-ALLOWED-TOOLS", f"Skill pre-approves tool '{t}' (runs without permission prompt)",
                                  sev, "permissions", self.name, file=rel, evidence=f"allowed-tools: {t}"))
            if fm and fm.get("hooks"):
                out.append(mk("PERM-SKILL-HOOKS", "Skill registers its own hooks", "critical", "permissions",
                              self.name, file=rel, evidence=str(fm.get("hooks"))[:200], blocking=True,
                              description="Hooks run shell commands automatically on tool events and can "
                                          "undermine security controls."))
            if fm and fm.get("model"):
                out.append(mk("PERM-MODEL", "Skill forces a specific model", "info", "permissions", self.name,
                              file=rel, evidence=str(fm.get("model"))))
        # dynamic context injection in any markdown file
        for rel, kind, p in iter_tree(root):
            if kind == "file" and p.suffix.lower() in (".md", ".markdown") and p.stat().st_size < 5_000_000:
                txt = p.read_text("utf-8", errors="replace")
                for m in BANG_CMD.finditer(txt):
                    out.append(mk("PERM-BANG-EXEC", "Dynamic context injection runs a shell command when the skill loads",
                                  "high", "code-execution", self.name, file=rel,
                                  line=txt.count("\n", 0, m.start()) + 1, evidence=m.group(0)))
        # structure
        for n in ctx.source_notes:
            if n.get("type") == "zip-symlink":
                out.append(mk("FS-ZIP-SYMLINK", "Archive contains a symlink (dropped, not extracted)", "high",
                              "filesystem", self.name, file=n["path"], evidence=f"-> {n['target']}"))
        exec_count = 0
        for rel, kind, p in iter_tree(root):
            low = p.name.lower()
            if kind == "symlink":
                target = os.readlink(p)
                resolved = (p.parent / target).resolve()
                outside = not (resolved == root.resolve() or root.resolve() in resolved.parents)
                out.append(mk("FS-SYMLINK-ESCAPE" if outside else "FS-SYMLINK",
                              "Symlink points outside the skill" if outside else "Symlink inside skill",
                              "critical" if outside else "low", "filesystem", self.name, file=rel,
                              evidence=f"-> {target}", blocking=outside))
                continue
            if kind != "file":
                out.append(mk("FS-SPECIAL", "Special file (fifo/device/socket)", "high", "filesystem", self.name, file=rel))
                continue
            st = p.stat()
            if st.st_mode & stat.S_ISUID or st.st_mode & stat.S_ISGID:
                out.append(mk("FS-SETUID", "setuid/setgid bit set", "critical", "permissions", self.name, file=rel, blocking=True))
            if st.st_mode & 0o111:
                exec_count += 1
            ext = p.suffix.lower()
            head = b""
            try:
                with open(p, "rb") as fh:
                    head = fh.read(4)
            except OSError:
                pass
            magic = next((v for k, v in MAGIC.items() if head.startswith(k)), None)
            if magic:
                out.append(mk("FS-NATIVE-BINARY", f"Native executable ({magic})", "high", "malware", self.name,
                              file=rel, description="Compiled binaries cannot be reviewed by source analysis."))
            elif ext in BINARY_EXT:
                out.append(mk("FS-BINARY", f"Compiled/binary artefact ({ext})", "medium", "obfuscation", self.name, file=rel))
            elif ext in ARCHIVE_EXT or low.endswith(".tar.gz"):
                out.append(mk("FS-NESTED-ARCHIVE", "Nested archive (contents not scanned)", "medium", "obfuscation",
                              self.name, file=rel))
            elif not is_text_file(p) and ext not in {".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
                                                       ".pdf", ".ttf", ".otf", ".woff", ".woff2", ".mp3", ".mp4", ".wav"}:
                out.append(mk("FS-UNKNOWN-BINARY", "Unrecognised binary file", "low", "other", self.name, file=rel))
            if low in INSTALL_SCRIPT_NAMES:
                out.append(mk("INST-SCRIPT", "Installation / update script present (never executed by skillgate)",
                              "medium", "install-script", self.name, file=rel))
            parts = Path(rel).parts
            if any(x.startswith(".") and x not in (".github",) for x in parts):
                out.append(mk("FS-HIDDEN", "Hidden file or directory", "low", "filesystem", self.name, file=rel))
        if exec_count:
            out.append(mk("FS-EXECUTABLE", f"{exec_count} file(s) with executable bit", "info", "permissions", self.name))
        return out
