"""Quarantine, installation control, registry and audit log."""
from __future__ import annotations

import datetime as dt
import fcntl
import json
import os
import re
import shutil
import stat
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Optional

from . import engine, report as rpt
from .config import Settings
from .hashing import diff_manifests, manifest, tree_hash
from .sources import AcquiredSource, SourceError, acquire, find_skill_dirs, select_skill

EXIT_OK, EXIT_ERROR, EXIT_BLOCKED, EXIT_NEEDS_APPROVAL, EXIT_NEEDS_ACK, EXIT_INTEGRITY = 0, 1, 3, 4, 5, 6


class GateError(Exception):
    pass


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ audit log
def audit(settings: Settings, event: str, **data) -> None:
    settings.ensure_dirs()
    rec = {"ts": now(), "event": event, "pid": os.getpid(), "user": os.environ.get("USER"), **data}
    with open(settings.audit_log, "a") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    os.chmod(settings.audit_log, 0o600)


# ------------------------------------------------------------------ registry
@contextmanager
def _locked(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(str(path) + ".lock", "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        yield


def load_registry(settings: Settings) -> dict:
    if settings.registry_file.exists():
        try:
            return json.loads(settings.registry_file.read_text())
        except ValueError:
            raise GateError(f"Registry {settings.registry_file} is corrupt – refusing to continue")
    return {"schema": "skillgate-registry/1", "skills": {}}


def save_registry(settings: Settings, reg: dict) -> None:
    tmp = settings.registry_file.with_suffix(".tmp")
    tmp.write_text(json.dumps(reg, indent=2, ensure_ascii=False))
    os.chmod(tmp, 0o600)
    os.replace(tmp, settings.registry_file)


# ------------------------------------------------------------------ quarantine
def _make_readonly(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for f in filenames:
            p = Path(dirpath) / f
            if not p.is_symlink():
                os.chmod(p, 0o400)
        os.chmod(dirpath, 0o500)


def _make_writable(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        os.chmod(dirpath, 0o700)
        for f in filenames:
            p = Path(dirpath) / f
            if not p.is_symlink():
                os.chmod(p, 0o600)


def _copy_snapshot(src: Path, dst: Path) -> None:
    def ignore(d, names):
        return [n for n in names if n == ".git"]
    shutil.copytree(src, dst, symlinks=True, ignore=ignore)


def quarantine_skill(settings: Settings, skill_dir: Path, acq: AcquiredSource) -> tuple:
    qid = dt.datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
    qdir = settings.quarantine_dir / qid
    qdir.mkdir(parents=True)
    os.chmod(qdir, 0o700)
    files = qdir / "files"
    _copy_snapshot(skill_dir, files)
    _make_readonly(files)
    meta = {"id": qid, "created_at": now(), "status": "scanning", "source": acq.original, "kind": acq.kind,
            "origin_url": acq.origin_url, "commit": acq.commit,
            "subpath": skill_dir.relative_to(acq.root).as_posix() if skill_dir != acq.root else "."}
    write_meta(qdir, meta)
    return qid, qdir, meta


def write_meta(qdir: Path, meta: dict) -> None:
    (qdir / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False))


def read_meta(qdir: Path) -> dict:
    return json.loads((qdir / "meta.json").read_text())


def list_quarantine(settings: Settings) -> list:
    out = []
    if settings.quarantine_dir.exists():
        for d in sorted(settings.quarantine_dir.iterdir()):
            if (d / "meta.json").exists():
                try:
                    out.append(read_meta(d))
                except ValueError:
                    continue
    return out


def delete_quarantine(settings: Settings, qid: str) -> None:
    qdir = _qdir(settings, qid)
    _make_writable(qdir)
    shutil.rmtree(qdir)
    audit(settings, "quarantine-delete", quarantine_id=qid)


def _qdir(settings: Settings, qid: str) -> Path:
    if not re.fullmatch(r"[0-9A-Za-z-]+", qid):
        raise GateError("Invalid quarantine id")
    matches = [d for d in settings.quarantine_dir.glob(qid + "*") if d.is_dir()]
    if len(matches) != 1:
        raise GateError(f"Quarantine entry '{qid}' not found (or ambiguous)")
    return matches[0]


# ------------------------------------------------------------------ scanning
def scan_source(settings: Settings, source: str, skill: Optional[str] = None, keep: str = "flagged") -> list:
    """Scan every skill (or the selected one) in a source. Returns list of (report, qid, paths)."""
    settings.ensure_dirs()
    acq = acquire(source, settings)
    try:
        dirs = [select_skill(acq, skill)] if skill else (find_skill_dirs(acq.root) or [acq.root])
        out = []
        for d in dirs:
            out.append(_scan_one(settings, acq, d, keep))
        return out
    finally:
        acq.cleanup()


def _scan_one(settings: Settings, acq: AcquiredSource, skill_dir: Path, keep: str):
    qid, qdir, meta = quarantine_skill(settings, skill_dir, acq)
    origin = {"source": acq.original, "kind": acq.kind, "origin_url": acq.origin_url, "commit": acq.commit,
              "subpath": meta["subpath"], "quarantine_id": qid}
    r = engine.scan_dir(qdir / "files", settings, origin, source_notes=acq.notes)
    jp, hp = rpt.save(r, settings)
    dec = r["risk"]["decision"]
    meta.update(status={"BLOCK": "blocked", "REQUIRE_APPROVAL": "needs-approval", "WARN": "warning",
                        "ALLOW": "clean"}[dec],
                report_id=r["report_id"], sha256=r["sha256"], risk_class=r["risk"]["risk_class"],
                score=r["risk"]["score"], skill_name=r["skill"]["name"])
    write_meta(qdir, meta)
    audit(settings, "scan", quarantine_id=qid, source=acq.original, sha256=r["sha256"],
          risk_class=r["risk"]["risk_class"], score=r["risk"]["score"], decision=dec, report_id=r["report_id"])
    if keep == "flagged" and dec == "ALLOW":
        delete_quarantine(settings, qid)
        qid = None
    return r, qid, (jp, hp)


# ------------------------------------------------------------------ installation
NAME_RX = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


def _target_name(r: dict, override: Optional[str]) -> str:
    name = (override or r["skill"]["name"] or "").strip().lower()
    if not NAME_RX.match(name):
        raise GateError(f"Skill name '{name}' is not a safe directory name; use --name")
    return name


def _normalise_perms(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        os.chmod(dirpath, 0o755)
        for f in filenames:
            p = Path(dirpath) / f
            if p.is_symlink():
                continue
            mode = p.stat().st_mode
            os.chmod(p, 0o755 if mode & stat.S_IXUSR else 0o644)


def install_from_quarantine(settings: Settings, qid: str, approved_by: str, name: Optional[str] = None,
                            target_dir: Optional[Path] = None, force: bool = False) -> dict:
    qdir = _qdir(settings, qid)
    meta = read_meta(qdir)
    r = rpt.find(settings, meta["report_id"])
    if r is None:
        raise GateError("Report for quarantine entry missing – rescan required")
    files = qdir / "files"
    # 1. integrity: the snapshot must still equal what was scanned
    current = tree_hash(files)
    if current != r["sha256"]:
        d = diff_manifests(r["files"], manifest(files))
        audit(settings, "integrity-fail", stage="pre-install", quarantine_id=qid, diff=d)
        raise GateError(f"Quarantine snapshot changed since scan ({d}) – refusing to install")
    dest_root = Path(target_dir).expanduser() if target_dir else settings.skills_dir
    dest_root.mkdir(parents=True, exist_ok=True)
    tname = _target_name(r, name)
    dest = dest_root / tname
    backup = None
    if dest.exists() or dest.is_symlink():
        if not force:
            raise GateError(f"{dest} already exists – use --force to replace (old version is backed up)")
        backup = settings.backups_dir / f"{tname}-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}"
        shutil.move(str(dest), str(backup))
    # 2. copy to a temp sibling, verify, atomically rename, verify again
    tmp = dest_root / f".skillgate-tmp-{uuid.uuid4().hex[:8]}"
    try:
        _copy_snapshot(files, tmp)
        _normalise_perms(tmp)
        h1 = tree_hash(tmp)
        if h1 != r["sha256"]:
            raise GateError("Hash mismatch after copy – aborting")
        os.rename(tmp, dest)
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        if backup:
            shutil.move(str(backup), str(dest))
        raise
    h2 = tree_hash(dest)
    if h2 != r["sha256"]:
        shutil.rmtree(dest, ignore_errors=True)
        audit(settings, "integrity-fail", stage="post-install", quarantine_id=qid, dest=str(dest))
        raise GateError("Hash mismatch after installation – installation rolled back")
    with _locked(settings.registry_file):
        reg = load_registry(settings)
        reg["skills"][str(dest.resolve())] = {
            "name": tname, "path": str(dest.resolve()), "sha256": h2, "manifest": r["files"],
            "source": r["skill"].get("source"), "origin_url": r["skill"].get("origin_url"),
            "commit": r["skill"].get("commit"), "report_id": r["report_id"], "risk_class": r["risk"]["risk_class"],
            "score": r["risk"]["score"], "decision": r["risk"]["decision"], "approved_by": approved_by,
            "installed_at": now(), "skillgate_version": r["skillgate_version"],
        }
        save_registry(settings, reg)
    meta.update(status="installed", installed_to=str(dest), installed_at=now(), approved_by=approved_by)
    write_meta(qdir, meta)
    audit(settings, "install", quarantine_id=qid, dest=str(dest), sha256=h2, risk_class=r["risk"]["risk_class"],
          approved_by=approved_by, backup=str(backup) if backup else None)
    return {"dest": str(dest), "sha256": h2, "backup": str(backup) if backup else None}


def uninstall(settings: Settings, name_or_path: str) -> str:
    with _locked(settings.registry_file):
        reg = load_registry(settings)
        key = next((k for k, v in reg["skills"].items() if v["name"] == name_or_path or k == name_or_path), None)
        if not key:
            raise GateError(f"'{name_or_path}' is not a registered skill")
        p = Path(key)
        backup = None
        if p.exists():
            backup = settings.backups_dir / f"{p.name}-uninstalled-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}"
            shutil.move(str(p), str(backup))
        del reg["skills"][key]
        save_registry(settings, reg)
    audit(settings, "uninstall", path=key, backup=str(backup) if backup else None)
    return str(backup) if backup else ""


# ------------------------------------------------------------------ verification
def candidate_skill_dirs(settings: Settings, extra_roots=()) -> list:
    roots = [settings.skills_dir, *extra_roots]
    out = []
    for root in roots:
        root = Path(root)
        if not root.is_dir():
            continue
        for d in sorted(root.iterdir()):
            if d.name.startswith(".skillgate-tmp-") or d.name == "synced":
                continue
            if d.is_dir() or d.is_symlink():
                out.append(d)
    return out


def verify(settings: Settings, extra_roots=()) -> dict:
    reg = load_registry(settings)
    res = {"ok": [], "tampered": [], "unregistered": [], "missing": []}
    seen = set()
    for d in candidate_skill_dirs(settings, extra_roots):
        key = str(d.resolve()) if not d.is_symlink() else str(d.absolute())
        seen.add(key)
        entry = reg["skills"].get(key)
        if d.is_symlink() or entry is None:
            res["unregistered"].append({"path": str(d), "symlink": d.is_symlink()})
            continue
        h = tree_hash(d)
        if h == entry["sha256"]:
            res["ok"].append({"path": key, "name": entry["name"]})
        else:
            res["tampered"].append({"path": key, "name": entry["name"],
                                    "diff": diff_manifests(entry["manifest"], manifest(d))})
    for k, v in reg["skills"].items():
        if k not in seen and not Path(k).exists():
            res["missing"].append({"path": k, "name": v["name"]})
    return res


def is_tty() -> bool:
    try:
        return sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get("SKILLGATE_FORCE_NONINTERACTIVE") != "1"
    except (AttributeError, ValueError):
        return False
