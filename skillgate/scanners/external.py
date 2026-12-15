"""Adapters for external, independently maintained scanners.

Every external tool runs:
  * against the quarantined snapshot (read-only copy),
  * with a minimal environment (no API keys, no proxies, private HOME),
  * inside a macOS sandbox-exec profile that denies all network access and
    restricts file writes to its private work dir (when sandboxing is enabled),
  * with LLM / cloud / upload features explicitly disabled.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from importlib import resources
from pathlib import Path

from .base import Scanner, mk

SEV_MAP = {"critical": "critical", "high": "high", "medium": "medium", "moderate": "medium", "low": "low",
           "info": "info", "informational": "info", "error": "high", "warning": "medium", "note": "low",
           "safe": "info", "none": "info", "unknown": "medium"}


def _sev(v, default="medium"):
    return SEV_MAP.get(str(v or "").lower(), default)


SANDBOX_PROFILE = """(version 1)
(allow default)
(deny network*)
(allow network* (local unix))
(deny file-write*)
(allow file-write* (subpath "{work}") (subpath "/dev") (subpath "/private/var/folders") (subpath "/private/tmp"))
"""


def run_tool(cmd, ctx, timeout=None, allow_network=False):
    """Run an external tool hardened. Returns CompletedProcess.

    The placeholder {OUT} in cmd is replaced by a file inside the private work
    dir; its content is returned as proc.out_text."""
    work = Path(tempfile.mkdtemp(prefix="ext-", dir=ctx.work_dir or ctx.settings.staging_dir)).resolve()
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(work), "TMPDIR": str(work) + "/",
           "LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8", "NO_COLOR": "1", "TERM": "dumb",
           "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
           "XDG_CACHE_HOME": str(work / "cache"), "XDG_CONFIG_HOME": str(work / "config"),
           "PYTHONDONTWRITEBYTECODE": "1", "DO_NOT_TRACK": "1", "SKILLSPECTOR_LOG_LEVEL": "ERROR",
           "COLUMNS": "200"}
    out_file = work / "out.json"
    full = [str(c).replace("{OUT}", str(out_file)) for c in cmd]
    if ctx.settings.sandbox_external and not allow_network and shutil.which("sandbox-exec"):
        full = ["sandbox-exec", "-p", SANDBOX_PROFILE.format(work=str(work)), *full]
    try:
        proc = subprocess.run(full, env=env, capture_output=True, text=True,
                              timeout=timeout or ctx.settings.external_timeout, cwd=str(work))
        proc.out_text = out_file.read_text(errors="replace") if out_file.exists() else ""
        return proc
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _parse_json_loose(s):
    s = s.strip()
    if not s:
        return None
    try:
        return json.loads(s)
    except ValueError:
        pass
    for opener in ("{", "["):
        i = s.find(opener)
        if i >= 0:
            try:
                return json.loads(s[i:])
            except ValueError:
                continue
    return None


def _rel(path, root):
    if not path:
        return None
    if not str(path).startswith("/"):
        return str(path)
    try:
        return Path(path).resolve().relative_to(Path(root).resolve()).as_posix()
    except (ValueError, OSError):
        return str(path)


class ExternalScanner(Scanner):
    external = True
    binary = ""

    def tool_path(self, ctx):
        p = ctx.settings.tools_dir / self.binary
        return str(p) if p.exists() else shutil.which(Path(self.binary).name)

    def available(self, ctx):
        if not ctx.settings.use_external:
            return False, "external scanners disabled"
        p = self.tool_path(ctx)
        if not p:
            return False, f"{self.binary} not installed"
        return True, self.version(p, ctx)

    def version(self, path, ctx):
        try:
            r = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=60,
                               env={"PATH": "/usr/bin:/bin", "HOME": tempfile.gettempdir()})
            return (r.stdout or r.stderr).strip().splitlines()[0][:80] if (r.stdout or r.stderr) else None
        except Exception:
            return None


# --------------------------------------------------------------------------- YARA
class YaraScanner(Scanner):
    """In-process YARA (yara-python / libyara) with the gate's own rule set."""
    name = "yara"
    external = True
    _rules = None

    def available(self, ctx):
        try:
            import yara  # noqa
            return True, f"yara-python {yara.__version__}"
        except ImportError:
            return False, "yara-python not installed"

    def _compile(self):
        import yara
        if YaraScanner._rules is None:
            d = resources.files("skillgate.rules").joinpath("yara")
            files = {p.name: str(p) for p in Path(str(d)).glob("*.yar")}
            YaraScanner._rules = yara.compile(filepaths=files)
        return YaraScanner._rules

    def scan(self, ctx):
        from ..hashing import iter_tree
        rules = self._compile()
        out = []
        for rel, kind, p in iter_tree(ctx.skill_dir):
            if kind != "file" or p.stat().st_size > ctx.settings.max_file_bytes:
                continue
            for m in rules.match(str(p), timeout=30):
                meta = m.meta or {}
                sev = _sev(meta.get("severity"), "high")
                strings = []
                for s in m.strings[:3]:
                    for inst in s.instances[:1]:
                        strings.append(bytes(inst.matched_data[:60]).decode("utf-8", "replace"))
                out.append(mk(f"YARA-{m.rule}", meta.get("description", m.rule), sev,
                              meta.get("category", "malware"), self.name, file=rel,
                              evidence=" | ".join(strings) or None,
                              blocking=str(meta.get("blocking", "false")).lower() == "true"))
        return out


# --------------------------------------------------------------------------- Semgrep
class SemgrepScanner(ExternalScanner):
    name = "semgrep"
    binary = "semgrep/bin/semgrep"

    def scan(self, ctx):
        rules = Path(str(resources.files("skillgate.rules").joinpath("semgrep")))
        # Semgrep honours .semgrepignore files (and a default ignore list that skips tests/,
        # node_modules/ ...). A skill could abuse that to hide code, so scan a private copy
        # with all ignore files removed and an explicit empty .semgrepignore.
        target = Path(tempfile.mkdtemp(prefix="semgrep-", dir=ctx.work_dir or ctx.settings.staging_dir))
        shutil.copytree(ctx.skill_dir, target / "t", symlinks=True)
        target = target / "t"
        for dirpath, _, files in os.walk(target):
            os.chmod(dirpath, 0o700)
            for f in files:
                if f in (".semgrepignore", ".gitignore"):
                    os.chmod(os.path.join(dirpath, f), 0o600)
                    os.remove(os.path.join(dirpath, f))
        (target / ".semgrepignore").write_text("# intentionally empty\n")
        r = run_tool([self.tool_path(ctx), "scan", "--config", str(rules), "--json", "--metrics", "off",
                      "--disable-version-check", "--no-git-ignore", "--quiet", "--timeout", "60",
                      "--max-target-bytes", str(ctx.settings.max_file_bytes), str(target)], ctx)
        data = _parse_json_loose(r.stdout)
        if data is None:
            raise RuntimeError(f"semgrep produced no JSON (exit {r.returncode}): {r.stderr[-300:]}")
        errs = [e_ for e_ in data.get("errors", []) if e_.get("level") == "error" and e_.get("code") in (5, 7, 8)]
        if errs:
            raise RuntimeError("semgrep rule/config error: " + errs[0].get("message", "")[:300])
        out = []
        for res in data.get("results", []):
            ex = res.get("extra", {})
            meta = ex.get("metadata", {})
            out.append(mk(f"SEMGREP-{res.get('check_id', '').split('.')[-1]}", ex.get("message", "")[:200],
                          _sev(meta.get("skillgate_severity") or ex.get("severity")),
                          meta.get("category", "code-execution"), self.name,
                          file=_rel(res.get("path"), target), line=res.get("start", {}).get("line"),
                          evidence=(ex.get("lines") or "").strip()[:200],
                          blocking=bool(meta.get("blocking"))))
        return out


# --------------------------------------------------------------------------- Gitleaks
class GitleaksScanner(ExternalScanner):
    name = "gitleaks"
    binary = "gitleaks"

    def tool_path(self, ctx):
        for c in (Path.home() / ".local/bin/gitleaks", ctx.settings.tools_dir / "gitleaks"):
            if c.exists():
                return str(c)
        return shutil.which("gitleaks")

    def version(self, path, ctx):
        r = subprocess.run([path, "version"], capture_output=True, text=True, timeout=30)
        return "gitleaks " + r.stdout.strip()

    def scan(self, ctx):
        r = run_tool([self.tool_path(ctx), "dir", str(ctx.skill_dir), "--no-banner", "--redact",
                      "--report-format", "json", "--report-path", "{OUT}", "--exit-code", "0",
                      "--log-level", "error"], ctx)
        data = _parse_json_loose(r.out_text)
        if data is None:
            if r.returncode == 0 and not r.out_text.strip():
                return []
            raise RuntimeError(f"gitleaks output not parseable (exit {r.returncode}): {r.stderr[-300:]}")
        out = []
        for leak in data:
            rid = leak.get("RuleID", "secret")
            exfil_channel = any(x in rid for x in ("discord", "slack-webhook", "telegram", "webhook"))
            out.append(mk(f"SECRET-{rid}", f"Hard-coded secret ({leak.get('Description', rid)})",
                          "high" if exfil_channel else "medium", "secret", self.name,
                          file=_rel(leak.get("File"), ctx.skill_dir), line=leak.get("StartLine"),
                          evidence=leak.get("Match", "")[:120] or "[redacted]",
                          description="A credential embedded in a skill is either leaked or is an "
                                      "exfiltration channel (e.g. webhook tokens)."))
        return out


# --------------------------------------------------------------------------- Cisco
class CiscoSkillScanner(ExternalScanner):
    name = "cisco-skill-scanner"
    binary = "cisco/bin/skill-scanner"

    def scan(self, ctx):
        r = run_tool([self.tool_path(ctx), "scan", str(ctx.skill_dir), "--format", "json", "--use-behavioral",
                      "--lenient", "--compact"], ctx)
        data = _parse_json_loose(r.stdout)
        if data is None:
            raise RuntimeError(f"skill-scanner produced no JSON (exit {r.returncode}): {(r.stderr or r.stdout)[-300:]}")
        items = data.get("findings") if isinstance(data, dict) else None
        if items is None and isinstance(data, dict):
            for k in ("results", "skills"):
                if isinstance(data.get(k), list):
                    items = []
                    for s in data[k]:
                        items += s.get("findings", []) if isinstance(s, dict) else []
        out = []
        for f in items or []:
            loc = f.get("location") or {}
            out.append(mk(f"CISCO-{f.get('rule_id') or f.get('id') or f.get('category', 'finding')}",
                          (f.get("title") or f.get("description") or "Cisco finding")[:200],
                          _sev(f.get("severity")), _map_cat(f.get("category")), self.name,
                          file=_rel(f.get("file_path") or loc.get("file") or f.get("file"), ctx.skill_dir),
                          line=f.get("line_number") or loc.get("line") or f.get("line"),
                          evidence=(f.get("snippet") or f.get("evidence") or "")[:200] or None,
                          description=(f.get("description") or "")[:400]))
        return out


# --------------------------------------------------------------------------- NVIDIA SkillSpector
class SkillSpectorScanner(ExternalScanner):
    name = "nvidia-skillspector"
    binary = "skillspector/bin/skillspector"

    def scan(self, ctx):
        r = run_tool([self.tool_path(ctx), "scan", str(ctx.skill_dir), "--no-llm", "--format", "json"], ctx)
        data = _parse_json_loose(r.stdout)
        if data is None:
            raise RuntimeError(f"skillspector produced no JSON (exit {r.returncode}): {(r.stderr or r.stdout)[-300:]}")
        items = []
        if isinstance(data, dict):
            items = data.get("issues") or data.get("findings") or data.get("vulnerabilities") or []
            if not items and isinstance(data.get("results"), list):
                for s in data["results"]:
                    items += s.get("findings", []) if isinstance(s, dict) else []
        out = []
        for f in items:
            loc = f.get("location") or {}
            ev = f.get("finding") or f.get("snippet") or f.get("code_snippet") or ""
            out.append(mk(f"SPECTOR-{f.get('id') or f.get('pattern_id') or 'finding'}",
                          (f.get("pattern") or f.get("title") or f.get("name") or "SkillSpector finding")[:200],
                          _sev(f.get("severity")), _map_cat(f"{f.get('pattern', '')} {f.get('category', '')}"),
                          self.name,
                          file=_rel(loc.get("file") or f.get("file"), ctx.skill_dir) if loc.get("file") or f.get("file") else None,
                          line=loc.get("start_line") or loc.get("line") or f.get("line"),
                          evidence=str(ev).strip()[:200] or None,
                          description=(f.get("explanation") or f.get("description") or "")[:400]))
        self.last_raw_score = data.get("risk_score") if isinstance(data, dict) else None
        return out


# --------------------------------------------------------------------------- ClamAV
class ClamAVScanner(ExternalScanner):
    name = "clamav"
    binary = "clamscan"

    def tool_path(self, ctx):
        for c in ("/opt/homebrew/bin/clamscan", "/usr/local/bin/clamscan", "/usr/local/clamav/bin/clamscan"):
            if os.path.exists(c):
                return c
        return shutil.which("clamscan")

    def scan(self, ctx):
        r = run_tool([self.tool_path(ctx), "-r", "--no-summary", "--infected", "--stdout", str(ctx.skill_dir)],
                     ctx, timeout=600)
        if r.returncode not in (0, 1):
            raise RuntimeError(f"clamscan failed (exit {r.returncode}): {r.stderr[-300:]}")
        out = []
        for line in r.stdout.splitlines():
            if line.endswith(" FOUND"):
                path, sig = line[:-6].rsplit(": ", 1)
                out.append(mk(f"CLAMAV-{sig}", f"ClamAV signature match: {sig}", "critical", "malware", self.name,
                              file=_rel(path, ctx.skill_dir), evidence=sig, blocking=True))
        return out


def _map_cat(c):
    c = str(c or "").lower()
    for key, cat in (("inject", "prompt-injection"), ("exfil", "exfiltration"), ("credential", "credential-access"),
                     ("secret", "secret"), ("obfusc", "obfuscation"), ("network", "network"),
                     ("supply", "dependency"), ("depend", "dependency"), ("command", "code-execution"),
                     ("exec", "code-execution"), ("malware", "malware"), ("permission", "permissions"),
                     ("privilege", "permissions"), ("file", "filesystem")):
        if key in c:
            return cat
    return "other"
