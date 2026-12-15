"""Acquire skills from untrusted sources into an isolated staging directory.

Supported: local folder, single file (SKILL.md / .md), ZIP (.zip / .skill),
Git URLs on allow-listed hosts (https only) incl. GitHub /tree/<ref>/<subdir>
links and the shorthand gh:owner/repo[/subdir][@ref].

Nothing from the source is ever executed: archives are extracted in Python with
path-traversal, symlink, size and file-count checks; git clones run with hooks,
LFS filters, submodules and the file protocol disabled.
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from .config import Settings


class SourceError(Exception):
    pass


@dataclass
class AcquiredSource:
    original: str
    kind: str  # local-dir | file | zip | git
    root: Path  # staging copy root (isolated temp dir)
    workdir: Path  # temp dir to clean up
    origin_url: Optional[str] = None
    commit: Optional[str] = None
    notes: list = field(default_factory=list)

    def cleanup(self) -> None:
        shutil.rmtree(self.workdir, ignore_errors=True)


_GH_TREE = re.compile(r"^/([^/]+)/([^/]+?)(?:\.git)?(?:/(?:tree|blob)/([^/]+)(?:/(.*))?)?/?$")


def parse_git_source(src: str, settings: Settings):
    """Return (clone_url, ref, subdir) or None if src is not a git source."""
    if src.startswith("gh:"):
        body = src[3:]
        ref = None
        if "@" in body:
            body, ref = body.rsplit("@", 1)
        parts = body.strip("/").split("/")
        if len(parts) < 2:
            raise SourceError("gh: shorthand must be gh:owner/repo[/subdir][@ref]")
        return f"https://github.com/{parts[0]}/{parts[1]}.git", ref, "/".join(parts[2:]) or None
    if re.match(r"^[a-z+]+://", src) or src.startswith("git@"):
        if src.startswith("git@") or not src.startswith("https://"):
            raise SourceError("Only https:// git URLs are allowed (no ssh/http/file/ext protocols)")
        u = urlparse(src)
        host = (u.hostname or "").lower()
        if host not in settings.allowed_git_hosts:
            raise SourceError(f"Git host '{host}' is not on the allow-list {settings.allowed_git_hosts}")
        if u.username or u.password:
            raise SourceError("URLs with embedded credentials are not allowed")
        m = _GH_TREE.match(u.path)
        if not m:
            raise SourceError(f"Unrecognised repository URL path: {u.path}")
        owner, repo, ref, sub = m.groups()
        return f"https://{host}/{owner}/{repo}.git", ref, sub
    return None


def _new_workdir(settings: Settings) -> Path:
    settings.ensure_dirs()
    d = Path(tempfile.mkdtemp(prefix="acq-", dir=settings.staging_dir))
    os.chmod(d, 0o700)
    return d


def _safe_join(base: Path, name: str) -> Path:
    if name.startswith("/") or name.startswith("\\") or re.match(r"^[A-Za-z]:", name):
        raise SourceError(f"Absolute path in archive: {name!r}")
    target = (base / name).resolve()
    if base.resolve() != target and base.resolve() not in target.parents:
        raise SourceError(f"Path traversal in archive: {name!r}")
    return target


def extract_zip(zpath: Path, dest: Path, settings: Settings, notes: list) -> None:
    total = 0
    try:
        zf = zipfile.ZipFile(zpath)
    except zipfile.BadZipFile as e:
        raise SourceError(f"Invalid ZIP: {e}") from e
    with zf:
        infos = zf.infolist()
        if len(infos) > settings.max_files:
            raise SourceError(f"Archive has too many entries ({len(infos)})")
        for info in infos:
            name = info.filename
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                # Never materialise symlinks from archives; record them as findings later.
                target = zf.read(info).decode("utf-8", "replace")
                notes.append({"type": "zip-symlink", "path": name, "target": target})
                continue
            if "\x00" in name or ".." in Path(name).parts:
                raise SourceError(f"Suspicious archive member name: {name!r}")
            out = _safe_join(dest, name)
            if info.is_dir():
                out.mkdir(parents=True, exist_ok=True)
                continue
            if info.file_size > settings.max_file_bytes:
                raise SourceError(f"Archive member too large: {name} ({info.file_size} bytes)")
            total += info.file_size
            if total > settings.max_total_bytes:
                raise SourceError("Archive exceeds total size limit (zip bomb protection)")
            out.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with zf.open(info) as src, open(out, "wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > settings.max_file_bytes:
                        raise SourceError(f"Member {name} expands beyond declared size")
                    dst.write(chunk)
            os.chmod(out, 0o600)


def _copy_tree_no_follow(src: Path, dst: Path, settings: Settings) -> None:
    count = 0
    total = 0
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        rel = Path(dirpath).relative_to(src)
        (dst / rel).mkdir(parents=True, exist_ok=True)
        for name in list(dirnames):
            p = Path(dirpath) / name
            if p.is_symlink():
                os.symlink(os.readlink(p), dst / rel / name)
                dirnames.remove(name)
        if ".git" in dirnames:
            dirnames.remove(".git")
        for f in filenames:
            p = Path(dirpath) / f
            count += 1
            if count > settings.max_files:
                raise SourceError("Source has too many files")
            if p.is_symlink():
                os.symlink(os.readlink(p), dst / rel / f)
                continue
            if not p.is_file():
                continue  # sockets, fifos, devices are skipped
            size = p.stat().st_size
            if size > settings.max_file_bytes:
                raise SourceError(f"File too large: {p} ({size} bytes)")
            total += size
            if total > settings.max_total_bytes:
                raise SourceError("Source exceeds total size limit")
            shutil.copyfile(p, dst / rel / f, follow_symlinks=False)


def _git(args: list, cwd: Optional[Path] = None, timeout: int = 180) -> str:
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(cwd or tempfile.gettempdir()),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_ALLOW_PROTOCOL": "https",
    }
    hardening = [
        "-c", "core.hooksPath=/dev/null",
        "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
        "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false",
        "-c", "submodule.recurse=false", "-c", "core.fsmonitor=false",
        "-c", "credential.helper=",
    ]
    r = subprocess.run(["git", *hardening, *args], cwd=cwd, env=env, capture_output=True,
                       text=True, timeout=timeout)
    if r.returncode != 0:
        raise SourceError(f"git {' '.join(args[:2])} failed: {r.stderr.strip()[:400]}")
    return r.stdout.strip()


def acquire(src: str, settings: Settings) -> AcquiredSource:
    workdir = _new_workdir(settings)
    root = workdir / "src"
    notes: list = []
    try:
        git = parse_git_source(src, settings)
        if git:
            url, ref, sub = git
            clone = workdir / "clone"
            args = ["clone", "--depth", "1", "--no-tags", "--single-branch", "--no-recurse-submodules"]
            if ref:
                args += ["--branch", ref]
            _git(args + ["--", url, str(clone)], timeout=settings.external_timeout)
            commit = _git(["rev-parse", "HEAD"], cwd=clone)
            base = clone
            if sub:
                base = _safe_join(clone, sub)
                if not base.exists():
                    raise SourceError(f"Sub-path '{sub}' not found in repository")
            root.mkdir()
            if base.is_file():
                shutil.copyfile(base, root / base.name)
            else:
                _copy_tree_no_follow(base, root, settings)
            shutil.rmtree(clone, ignore_errors=True)
            return AcquiredSource(src, "git", root, workdir, origin_url=url + (f"#{sub}" if sub else ""),
                                  commit=commit, notes=notes)

        p = Path(src).expanduser()
        if not p.exists() and not p.is_symlink():
            raise SourceError(f"Source not found: {src}")
        if p.is_symlink():
            notes.append({"type": "source-is-symlink", "path": str(p), "target": os.readlink(p)})
            p = p.resolve()
        root.mkdir()
        if p.is_dir():
            _copy_tree_no_follow(p, root, settings)
            return AcquiredSource(src, "local-dir", root, workdir, origin_url=str(p.resolve()), notes=notes)
        if p.suffix.lower() in (".zip", ".skill") or zipfile.is_zipfile(p):
            extract_zip(p, root, settings, notes)
            return AcquiredSource(src, "zip", root, workdir, origin_url=str(p.resolve()), notes=notes)
        if p.is_file():
            if p.stat().st_size > settings.max_file_bytes:
                raise SourceError("File too large")
            # a single instruction file becomes a one-file skill
            name = "SKILL.md" if p.suffix.lower() in (".md", ".markdown") else p.name
            shutil.copyfile(p, root / name)
            return AcquiredSource(src, "file", root, workdir, origin_url=str(p.resolve()), notes=notes)
        raise SourceError(f"Unsupported source type: {src}")
    except Exception:
        shutil.rmtree(workdir, ignore_errors=True)
        raise


def find_skill_dirs(root: Path) -> list:
    """Every directory that contains a SKILL.md (case-insensitive), relative to root."""
    found = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules")]
        if any(f.lower() == "skill.md" for f in filenames):
            found.append(Path(dirpath))
    return sorted(found)


def select_skill(acq: AcquiredSource, name: Optional[str]) -> Path:
    dirs = find_skill_dirs(acq.root)
    if name:
        for d in dirs:
            if d.name == name or d.relative_to(acq.root).as_posix() == name:
                return d
        raise SourceError(f"No skill named '{name}' in source. Found: {[d.name for d in dirs] or 'none'}")
    if (acq.root / "SKILL.md").exists() or (acq.root / "skill.md").exists():
        return acq.root
    if len(dirs) == 1:
        return dirs[0]
    if not dirs:
        raise SourceError("No SKILL.md found in source – not a Claude skill")
    raise SourceError("Source contains several skills; choose one with --skill: "
                      + ", ".join(d.relative_to(acq.root).as_posix() for d in dirs))
