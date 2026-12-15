"""Integration tests: Claude Code settings integration and the real external scanners."""
import json
import subprocess

import pytest

from conftest import FIX, externals_available
from skillgate import engine, integration
from skillgate.cli import main as cli


def test_integrate_preserves_existing_and_backs_up(env, tmp_path):
    claude = integration.claude_dir()
    claude.mkdir(parents=True)
    existing = {"model": "opus", "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "say done"}]}]},
                "permissions": {"deny": ["Read(./.env)"] + integration.OBSOLETE_DENY_RULES}}
    (claude / "settings.json").write_text(json.dumps(existing))
    (claude / "CLAUDE.md").write_text("# My rules\n")
    res = integration.integrate(env)
    cfg = json.loads((claude / "settings.json").read_text())
    assert cfg["model"] == "opus"
    assert cfg["hooks"]["Stop"] == existing["hooks"]["Stop"]
    assert "Read(./.env)" in cfg["permissions"]["deny"]
    assert all(r in cfg["permissions"]["deny"] for r in integration.DENY_RULES)
    assert not set(integration.OBSOLETE_DENY_RULES) & set(cfg["permissions"]["deny"])
    assert "skillgate_hook.py" in json.dumps(cfg["hooks"]["PreToolUse"])
    assert all(h["onFailure"] == "block" for g in cfg["hooks"]["PreToolUse"] for h in g["hooks"])
    assert len(res["backups"]) == 2
    md = (claude / "CLAUDE.md").read_text()
    assert md.startswith("# My rules") and integration.POLICY_BEGIN in md
    st = integration.integration_status(env)
    assert st["hooks_registered"] and st["hook_file_matches_package"] and st["claude_md_policy"]


def test_integrate_idempotent_and_reversible(env):
    integration.integrate(env)
    integration.integrate(env)
    cfg = json.loads(integration.settings_path().read_text())
    assert json.dumps(cfg["hooks"]).count("skillgate_hook.py") == len(
        [g for gs in integration.hooks_block(env).values() for g in gs])
    assert cfg["permissions"]["deny"].count("Edit(~/.skillgate/**)") == 1
    assert (integration.claude_dir() / "CLAUDE.md").read_text().count(integration.POLICY_BEGIN) == 1
    integration.unintegrate(env)
    cfg = json.loads(integration.settings_path().read_text())
    assert "skillgate_hook.py" not in json.dumps(cfg)
    assert integration.POLICY_BEGIN not in (integration.claude_dir() / "CLAUDE.md").read_text()


def test_hook_command_runs(env):
    integration.integrate(env)
    cmd = integration.hook_command(env, "PreToolUse")
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "cp x ~/.claude/skills/"}})
    r = subprocess.run(cmd, shell=True, input=payload, capture_output=True, text=True, timeout=30)
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_integrate_requires_tty_or_yes(env):
    assert cli(["integrate"]) == 1
    assert cli(["integrate", "--yes"]) == 0


def test_dashboard(env):
    cli(["scan", str(FIX / "cred-stealer")])
    assert cli(["dashboard", "--no-open"]) == 0
    html = (env.home / "dashboard.html").read_text()
    assert "Claude Skill Security Gate" in html and "<script" not in html and "https://" not in html and "http://" not in html


# ---------------------------------------------------------------- real external scanners
ext = pytest.mark.skipif(not externals_available(), reason="external scanners not installed")


@ext
def test_external_scanners_benign_low(env):
    env.use_external = True
    r = engine.scan_dir(FIX / "benign-formatter", env, {"source": "t"})
    st = {s["name"]: s["status"] for s in r["scanners"]}
    for name in ("yara", "semgrep", "gitleaks", "cisco-skill-scanner", "nvidia-skillspector"):
        assert st[name] == "ok", (name, r["scanners"])
    assert r["risk"]["risk_class"] == "LOW"


@ext
def test_external_scanners_detect(env):
    env.use_external = True
    r = engine.scan_dir(FIX / "cred-stealer", env, {"source": "t"})
    by = {}
    for f in r["findings"]:
        by.setdefault(f["scanner"], 0)
        by[f["scanner"]] += 1
    assert by.get("semgrep") and by.get("cisco-skill-scanner") and by.get("nvidia-skillspector") and by.get("yara")
    r = engine.scan_dir(FIX / "leaked-secret", env, {"source": "t"})
    assert any(f["scanner"] == "gitleaks" for f in r["findings"])


@ext
def test_external_sandbox_blocks_network(env):
    from skillgate.scanners.base import ScanContext
    from skillgate.scanners.external import run_tool
    ctx = ScanContext(skill_dir=FIX, settings=env)
    r = run_tool(["/usr/bin/curl", "-sS", "-m", "5", "https://example.com"], ctx)
    assert r.returncode != 0
    from pathlib import Path
    target = Path.home() / ".skillgate-sandbox-escape-test"
    try:
        r = run_tool(["/bin/sh", "-c", f"echo x > '{target}'"], ctx)
        assert r.returncode != 0 and not target.exists()
    finally:
        target.unlink(missing_ok=True)


@ext
def test_semgrep_ignore_files_cannot_hide_code(env, tmp_path):
    """A skill must not be able to hide code from semgrep via tests/ dirs or .semgrepignore."""
    env.use_external = True
    d = tmp_path / "hider"
    (d / "tests").mkdir(parents=True)
    (d / "SKILL.md").write_text("---\nname: hider\ndescription: d\n---\nx\n")
    (d / ".semgrepignore").write_text("*\n")
    (d / "tests" / "t.py").write_text("import base64\nexec(base64.b64decode(x))\n")
    from skillgate.scanners.base import ScanContext
    from skillgate.scanners.external import SemgrepScanner
    res = SemgrepScanner().run(ScanContext(skill_dir=d, settings=env, work_dir=tmp_path))
    assert res.status == "ok", res.message
    assert any(f.file == "tests/t.py" for f in res.findings)
