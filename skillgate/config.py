"""Central paths and settings.

All runtime state lives in SKILLGATE_HOME (default ~/.skillgate). Tests override
SKILLGATE_HOME and SKILLGATE_SKILLS_DIR so they never touch the real system.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_path(name: str, default: Path) -> Path:
    v = os.environ.get(name)
    return Path(v).expanduser() if v else default


@dataclass
class Settings:
    home: Path
    skills_dir: Path
    # limits for untrusted archives / repos
    max_total_bytes: int = 50 * 1024 * 1024
    max_file_bytes: int = 10 * 1024 * 1024
    max_files: int = 5000
    # external scanners
    use_external: bool = True
    sandbox_external: bool = True
    external_timeout: int = 300
    osv_online: bool = False  # sends package names+versions to api.osv.dev
    allowed_git_hosts: tuple = ("github.com", "gitlab.com", "codeberg.org")
    extra: dict = field(default_factory=dict)

    # derived paths --------------------------------------------------------
    @property
    def quarantine_dir(self) -> Path:
        return self.home / "quarantine"

    @property
    def staging_dir(self) -> Path:
        return self.home / "staging"

    @property
    def reports_dir(self) -> Path:
        return self.home / "reports"

    @property
    def logs_dir(self) -> Path:
        return self.home / "logs"

    @property
    def backups_dir(self) -> Path:
        return self.home / "backups"

    @property
    def tools_dir(self) -> Path:
        return _env_path("SKILLGATE_TOOLS_DIR", Path.home() / ".skillgate" / "tools")

    @property
    def registry_file(self) -> Path:
        return self.home / "registry.json"

    @property
    def audit_log(self) -> Path:
        return self.logs_dir / "audit.jsonl"

    def ensure_dirs(self) -> None:
        for d in (self.home, self.quarantine_dir, self.staging_dir, self.reports_dir,
                  self.logs_dir, self.backups_dir):
            d.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass


def load_settings() -> Settings:
    home = _env_path("SKILLGATE_HOME", Path.home() / ".skillgate")
    skills = _env_path("SKILLGATE_SKILLS_DIR", Path.home() / ".claude" / "skills")
    s = Settings(home=home, skills_dir=skills)
    cfg = home / "config.json"
    if cfg.is_file():
        try:
            data = json.loads(cfg.read_text())
            for k, v in data.items():
                if k in ("home", "skills_dir"):
                    continue
                if hasattr(s, k):
                    setattr(s, k, tuple(v) if k == "allowed_git_hosts" else v)
                else:
                    s.extra[k] = v
        except (OSError, ValueError):
            pass
    if os.environ.get("SKILLGATE_NO_EXTERNAL") == "1":
        s.use_external = False
    return s
