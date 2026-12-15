import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures" / "skills"
sys.path.insert(0, str(ROOT))


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Isolated skillgate home, skills dir and Claude dir – never touches the real system."""
    home = tmp_path / "sghome"
    skills = tmp_path / "skills"
    claude = tmp_path / "claude"
    for k, v in {"SKILLGATE_HOME": home, "SKILLGATE_SKILLS_DIR": skills, "SKILLGATE_CLAUDE_DIR": claude}.items():
        monkeypatch.setenv(k, str(v))
    monkeypatch.setenv("SKILLGATE_NO_EXTERNAL", "1")
    monkeypatch.setenv("SKILLGATE_FORCE_NONINTERACTIVE", "1")
    monkeypatch.setenv("SKILLGATE_NO_GUI", "1")
    from skillgate.config import load_settings
    s = load_settings()
    s.ensure_dirs()
    return s


@pytest.fixture
def fixture_copy(tmp_path):
    def _copy(name):
        dst = tmp_path / "src" / name
        shutil.copytree(FIX / name, dst, symlinks=True)
        return dst
    return _copy


def externals_available():
    tools = Path.home() / ".skillgate" / "tools"
    return all((tools / p).exists() for p in ("semgrep/bin/semgrep", "cisco/bin/skill-scanner",
                                               "skillspector/bin/skillspector"))
