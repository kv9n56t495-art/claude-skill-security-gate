"""Deterministic content hashing for skill trees.

The tree hash covers every regular file (relative POSIX path + SHA-256 of the
content) and every symlink (relative path + link target). File modes are not
part of the hash, because the installer deliberately normalises permissions.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

# Files written by tooling that must never change the identity of a skill.
IGNORED_NAMES = {".DS_Store"}
IGNORED_DIRS = {".git"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_tree(root: Path):
    """Yield (relpath, kind, abs_path) sorted, never following symlinks."""
    root = Path(root)
    entries = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        dp = Path(dirpath)
        # directory symlinks appear in dirnames but os.walk won't descend; record them
        for d in list(dirnames):
            p = dp / d
            if p.is_symlink():
                entries.append((p.relative_to(root).as_posix(), "symlink", p))
                dirnames.remove(d)
        for f in filenames:
            if f in IGNORED_NAMES:
                continue
            p = dp / f
            kind = "symlink" if p.is_symlink() else ("file" if p.is_file() else "other")
            entries.append((p.relative_to(root).as_posix(), kind, p))
    entries.sort(key=lambda e: e[0])
    return entries


def manifest(root: Path) -> dict:
    """Return {relpath: "sha256:<hex>" | "symlink:<target>" | "other"}."""
    out = {}
    for rel, kind, p in iter_tree(root):
        if kind == "file":
            out[rel] = "sha256:" + sha256_file(p)
        elif kind == "symlink":
            out[rel] = "symlink:" + os.readlink(p)
        else:
            out[rel] = "other"
    return out


def tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for rel, digest in manifest(root).items():
        h.update(rel.encode("utf-8", "surrogateescape"))
        h.update(b"\0")
        h.update(digest.encode())
        h.update(b"\n")
    return h.hexdigest()


def diff_manifests(expected: dict, actual: dict) -> dict:
    return {
        "missing": sorted(set(expected) - set(actual)),
        "added": sorted(set(actual) - set(expected)),
        "changed": sorted(k for k in set(expected) & set(actual) if expected[k] != actual[k]),
    }
