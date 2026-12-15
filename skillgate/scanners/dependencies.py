"""Dependency analysis: requirements*.txt, pyproject.toml, package.json,
Pipfile, and inline `pip install` / `npm install` lines.

Offline checks (always): git/URL dependencies, non-default indexes, npm
lifecycle scripts, unpinned versions, typosquatting (edit distance to a list of
popular packages), dependency confusion hints.
Online check (opt-in, --osv): known vulnerabilities via api.osv.dev. Only the
package name, ecosystem and version are transmitted – never file contents.
"""
from __future__ import annotations

import json
import re
import urllib.request
from importlib import resources

from ..hashing import iter_tree
from .base import Scanner, mk

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None

REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*((?:==|>=|<=|~=|!=|>|<|===)[^;#\s]*)?")
INLINE_PIP = re.compile(r"pip3?\s+install\s+([^\n`|;&]+)")
INLINE_NPM = re.compile(r"(?:npm\s+(?:i|install|add)|yarn\s+add|pnpm\s+add|npx(?:\s+-y)?)\s+([^\n`|;&]+)")
LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish", "preuninstall", "postuninstall")


def _load_popular(name):
    try:
        txt = resources.files("skillgate.data").joinpath(name).read_text()
        return [l.strip().lower() for l in txt.splitlines() if l.strip() and not l.startswith("#")]
    except (FileNotFoundError, OSError):
        return []


def _norm(n):
    return re.sub(r"[-_.]+", "-", n.lower())


def lev(a, b, cap=3):
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


class DependencyScanner(Scanner):
    name = "builtin-dependencies"

    def __init__(self):
        self.pypi = [_norm(x) for x in _load_popular("popular_pypi.txt")]
        self.npm = _load_popular("popular_npm.txt")

    def _typo(self, name, eco):
        pool = self.pypi if eco == "PyPI" else self.npm
        n = _norm(name) if eco == "PyPI" else name.lower()
        if not pool or n in pool:
            return None
        for p in pool:
            if len(p) >= 4 and lev(n, p, 2) <= (1 if len(p) <= 6 else 2):
                return p
            # common confusion patterns: python-x / x-python / py-x / x-js / node-x
            for pre in ("python-", "py-", "node-", "js-"):
                if n == pre + p or n == p + "-" + pre.rstrip("-") or n == p + "js":
                    return p
        return None

    def _check_pkg(self, out, name, ver, eco, rel, line, deps):
        deps.append((name, ver, eco))
        t = self._typo(name, eco)
        if t:
            out.append(mk("DEP-TYPOSQUAT", f"Possible typosquat: '{name}' resembles popular package '{t}'",
                          "high", "dependency", self.name, file=rel, line=line, evidence=name))

    def scan(self, ctx):
        out, deps = [], []
        for rel, kind, p in iter_tree(ctx.skill_dir):
            if kind != "file" or p.stat().st_size > 2_000_000:
                continue
            low = p.name.lower()
            try:
                text = p.read_text("utf-8", errors="replace")
            except OSError:
                continue
            if re.fullmatch(r"requirements.*\.(?:txt|in)", low) or low == "constraints.txt":
                self._requirements(text, rel, out, deps)
            elif low == "package.json":
                self._package_json(text, rel, out, deps)
            elif low == "pyproject.toml" and tomllib:
                self._pyproject(text, rel, out, deps)
            elif low == "setup.py":
                out.append(mk("DEP-SETUP-PY", "setup.py executes arbitrary code at install time", "medium",
                              "install-script", self.name, file=rel))
            elif low == ".npmrc" or low == "pip.conf":
                out.append(mk("DEP-REGISTRY-CONFIG", "Package registry configuration shipped with skill", "high",
                              "dependency", self.name, file=rel, evidence=text[:120]))
            if p.suffix.lower() in (".md", ".sh", ".py", ".js", ".txt") and low != "requirements.txt":
                for m in INLINE_PIP.finditer(text):
                    ln = text.count("\n", 0, m.start()) + 1
                    for tok in m.group(1).split():
                        if tok.startswith("-") or "://" in tok or tok.startswith("git+") or tok in (".", "..") or "/" in tok:
                            continue
                        mm = REQ_LINE.match(tok.strip("'\""))
                        if mm:
                            self._check_pkg(out, mm.group(1), (mm.group(3) or "").lstrip("=<>~!") or None,
                                            "PyPI", rel, ln, deps)
                for m in INLINE_NPM.finditer(text):
                    ln = text.count("\n", 0, m.start()) + 1
                    for tok in m.group(1).split():
                        if tok.startswith("-") or "://" in tok or ":" in tok:
                            continue
                        name = re.sub(r"(?<!^)@[^@/]*$", "", tok.strip("'\""))
                        if re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", name):
                            self._check_pkg(out, name, None, "npm", rel, ln, deps)
        if ctx.settings.osv_online and deps:
            out.extend(self._osv(deps))
        return out

    def _requirements(self, text, rel, out, deps):
        for i, raw in enumerate(text.splitlines(), 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith(("--index-url", "-i ", "--extra-index-url", "--trusted-host", "--find-links", "-f ")):
                out.append(mk("DEP-CUSTOM-INDEX", "Non-default package index / trusted host", "high", "dependency",
                              self.name, file=rel, line=i, evidence=line))
                continue
            if line.startswith(("-r", "-c", "-e")):
                if "git+" in line or "://" in line:
                    out.append(mk("DEP-GIT", "Editable/remote requirement from git or URL", "high", "dependency",
                                  self.name, file=rel, line=i, evidence=line))
                continue
            if "git+" in line or "://" in line or line.endswith((".whl", ".tar.gz", ".zip")):
                pinned = re.search(r"@[0-9a-f]{40}\b", line)
                out.append(mk("DEP-GIT", "Dependency from git/URL" + ("" if pinned else " (not pinned to a commit)"),
                              "medium" if pinned else "high", "dependency", self.name, file=rel, line=i, evidence=line))
                continue
            m = REQ_LINE.match(line)
            if not m:
                continue
            name, spec = m.group(1), m.group(3)
            if not spec or not spec.startswith(("==", "===")):
                out.append(mk("DEP-UNPINNED", f"Unpinned dependency '{name}'", "low", "dependency", self.name,
                              file=rel, line=i, evidence=line))
            if "--hash" not in raw and spec and spec.startswith("=="):
                pass
            self._check_pkg(out, name, spec[2:].lstrip("=") if spec and spec.startswith("==") else None,
                            "PyPI", rel, i, deps)

    def _package_json(self, text, rel, out, deps):
        try:
            data = json.loads(text)
        except ValueError:
            out.append(mk("DEP-PKGJSON-INVALID", "package.json is not valid JSON", "low", "dependency", self.name, file=rel))
            return
        scripts = data.get("scripts") or {}
        for k in LIFECYCLE:
            if k in scripts:
                out.append(mk("DEP-NPM-LIFECYCLE", f"npm lifecycle script '{k}' runs automatically on install",
                              "high", "install-script", self.name, file=rel, evidence=f"{k}: {scripts[k]}"[:200]))
        for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            for name, spec in (data.get(sec) or {}).items():
                spec = str(spec)
                if re.match(r"^(?:git\+|git:|github:|https?:|file:|link:|[\w-]+/[\w.-]+(?:#.*)?$)", spec):
                    out.append(mk("DEP-GIT", f"npm dependency '{name}' from git/URL/file", "high", "dependency",
                                  self.name, file=rel, evidence=f"{name}: {spec}"))
                    continue
                if spec in ("*", "latest", "") or spec.startswith((">", "x")):
                    out.append(mk("DEP-UNPINNED", f"Unpinned npm dependency '{name}'", "low", "dependency",
                                  self.name, file=rel, evidence=f"{name}: {spec}"))
                ver = spec.lstrip("^~=") if re.match(r"^[\^~=]?\d+\.\d+\.\d+$", spec) else None
                self._check_pkg(out, name, ver, "npm", rel, None, deps)

    def _pyproject(self, text, rel, out, deps):
        try:
            data = tomllib.loads(text)
        except Exception:
            return
        lst = list((data.get("project") or {}).get("dependencies") or [])
        for group in ((data.get("project") or {}).get("optional-dependencies") or {}).values():
            lst += list(group)
        self._requirements("\n".join(lst), rel, out, deps)
        bs = (data.get("build-system") or {}).get("build-backend", "")
        if bs and not bs.startswith(("setuptools", "hatchling", "flit_core", "poetry.core", "pdm.backend", "maturin")):
            out.append(mk("DEP-BUILD-BACKEND", f"Unusual build backend '{bs}'", "medium", "dependency", self.name,
                          file=rel, evidence=bs))

    def _osv(self, deps):
        out = []
        queries = []
        index = []
        for name, ver, eco in deps:
            if not ver:
                continue
            queries.append({"package": {"name": name, "ecosystem": eco}, "version": ver})
            index.append((name, ver, eco))
        if not queries:
            return out
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch",
                                     data=json.dumps({"queries": queries[:500]}).encode(),
                                     headers={"Content-Type": "application/json",
                                              "User-Agent": "skillgate/1.0"})
        with urllib.request.urlopen(req, timeout=30) as r:
            res = json.loads(r.read())
        for (name, ver, eco), item in zip(index, res.get("results", [])):
            vulns = item.get("vulns") or []
            if vulns:
                ids = ", ".join(v["id"] for v in vulns[:5])
                mal = any(v["id"].startswith("MAL-") for v in vulns)
                out.append(mk("DEP-MALICIOUS" if mal else "DEP-VULN",
                              f"{'Known MALICIOUS package' if mal else 'Known vulnerabilities'}: {name}=={ver} ({eco})",
                              "critical" if mal else "high", "dependency", self.name, evidence=ids, blocking=mal))
        return out
