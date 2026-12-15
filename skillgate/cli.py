"""skillgate command line interface."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from . import __version__, dashboard, gate, integration, report as rpt
from .config import load_settings
from .engine import default_scanners
from .scanners.base import ScanContext
from .sources import SourceError

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def p(msg=""):
    print(msg, flush=True)


def _print_report(r, paths, as_json):
    if as_json:
        p(json.dumps(r, indent=2, ensure_ascii=False))
        return
    p(rpt.render_text(r, color=USE_COLOR))
    p(f"\n  Reports:   {paths[0]}\n             {paths[1]}")


# ------------------------------------------------------------------ commands
def cmd_scan(a, s):
    if a.osv:
        s.osv_online = True
    results = gate.scan_source(s, a.source, a.skill, keep="all" if a.keep else "flagged")
    worst = 0
    for r, qid, paths in results:
        _print_report(r, paths, a.json)
        if qid and not a.json:
            p(f"  Quarantine: {qid}  (snapshot kept for inspection)")
        worst = max(worst, {"ALLOW": 0, "WARN": 0, "REQUIRE_APPROVAL": gate.EXIT_NEEDS_APPROVAL,
                            "BLOCK": gate.EXIT_BLOCKED}[r["risk"]["decision"]])
    return worst


GUI_SCRIPT = ['on run argv',
              'display dialog (item 1 of argv) with title "Skill Security Gate" with icon caution '
              'buttons {"Cancel", "Approve"} default button "Cancel" cancel button "Cancel" '
              'giving up after 120',
              'end run']


def _gui_confirm(r) -> bool:
    """Native macOS dialog: a human click outside Claude's control (used when there is no TTY)."""
    if os.environ.get("SKILLGATE_NO_GUI") == "1" or sys.platform != "darwin":
        return False
    top = [f"- {f['severity'].upper()}: {f['title']}" for f in r["findings"]
           if f["severity"] in ("critical", "high", "medium")][:5]
    text = (f"Skill '{r['skill']['name']}' has {r['risk']['risk_class']} risk "
            f"(Score {r['risk']['score']}/100) and is blocked by default.\n\n" + "\n".join(top) +
            f"\n\nSHA-256: {r['sha256'][:12]}\n\nInstall it anyway?")
    args = ["osascript"] + [x for line in GUI_SCRIPT for x in ("-e", line)] + [text]  # text as argv: no injection
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=150).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "button returned:Approve" in out and "gave up:true" not in out


def _confirm_high(r) -> bool:
    cls = r["risk"]["risk_class"]
    if not gate.is_tty():
        p(f"\n  {cls} risk: waiting for confirmation in the macOS dialog (120 s) …")
        ok = _gui_confirm(r)
        p("  Confirmed in macOS dialog." if ok else "  Not confirmed. Refusing.")
        return ok
    p(f"\n  !!! {cls} RISK – this skill is blocked by default. !!!")
    p("  You are about to install it anyway. Review the findings above and the HTML report first.")
    code = r["sha256"][:12]
    ans = input(f"  To confirm, type exactly:  INSTALL {code}\n  > ").strip()
    return ans == f"INSTALL {code}"


def _confirm_medium(r, accept) -> bool:
    p("\n  WARNING (MEDIUM risk): the skill has findings that need your attention:")
    for f in r["findings"]:
        if f["severity"] in ("medium", "high"):
            p(f"    - {f['title']} ({f.get('file') or ''})")
    if accept:
        p("  Confirmed: proceeding.")
        return True
    if not gate.is_tty():
        p("  Non-interactive: re-run with --accept-medium after reviewing the warnings.")
        return False
    return input("  Install anyway? [y/N] ").strip().lower() in ("y", "yes", "j", "ja")


def cmd_install(a, s):
    if a.osv:
        s.osv_online = True
    results = gate.scan_source(s, a.source, a.skill, keep="all")
    if len(results) != 1:
        p("Exactly one skill must be selected (use --skill).")
        return gate.EXIT_ERROR
    r, qid, paths = results[0]
    _print_report(r, paths, False)
    dec = r["risk"]["decision"]
    approved_by = "auto:LOW"
    if dec == "BLOCK":
        p(f"\n  BLOCKED ({r['risk']['risk_class']}). The skill stays in quarantine: {qid}")
        p(f"  Inspect: skillgate quarantine show {qid}")
        p(f"  Release it anyway (asks you to confirm):  skillgate approve {qid}")
        return gate.EXIT_BLOCKED
    if dec == "REQUIRE_APPROVAL":
        if not a.allow_high:
            p(f"\n  BLOCKED by default (HIGH). Quarantine id: {qid}")
            p(f"  Release it (asks you to confirm):  skillgate approve {qid}")
            return gate.EXIT_NEEDS_APPROVAL
        if not _confirm_high(r):
            gate.audit(s, "approval-denied", quarantine_id=qid)
            p("  Not confirmed – nothing installed.")
            return gate.EXIT_NEEDS_APPROVAL
        approved_by = f"human:{os.environ.get('USER')}:HIGH"
        gate.audit(s, "approval-granted", quarantine_id=qid, risk_class="HIGH", sha256=r["sha256"])
    elif dec == "WARN":
        if not _confirm_medium(r, a.accept_medium):
            p(f"  Not installed. Quarantine id: {qid}")
            p(f"  Release it (asks you to confirm):  skillgate approve {qid}")
            return gate.EXIT_NEEDS_ACK
        approved_by = "ack:MEDIUM" + (":flag" if a.accept_medium else f":human:{os.environ.get('USER')}")
    res = gate.install_from_quarantine(s, qid, approved_by, name=a.name,
                                       target_dir=Path(a.target_dir) if a.target_dir else None, force=a.force)
    p(f"\n  INSTALLED -> {res['dest']}")
    p(f"  SHA-256 verified after copy: {res['sha256']}")
    if res["backup"]:
        p(f"  Previous version backed up to {res['backup']}")
    return gate.EXIT_OK


def cmd_approve(a, s):
    qdir = gate._qdir(s, a.id)
    meta = gate.read_meta(qdir)
    r = rpt.find(s, meta["report_id"])
    p(rpt.render_text(r, color=USE_COLOR))
    if meta.get("status") == "installed":
        p("  Already installed.")
        return gate.EXIT_OK
    if r["risk"]["decision"] in ("BLOCK", "REQUIRE_APPROVAL"):
        cls = r["risk"]["risk_class"]
        if not _confirm_high(r):
            gate.audit(s, "approval-denied", quarantine_id=meta["id"], risk_class=cls)
            return gate.EXIT_BLOCKED if r["risk"]["decision"] == "BLOCK" else gate.EXIT_NEEDS_APPROVAL
        by = f"human:{os.environ.get('USER')}:{cls}"
    elif r["risk"]["decision"] == "WARN":
        # without TTY the human already confirmed via the hook's permission dialog
        # (same trust level as `install --accept-medium`)
        if not _confirm_medium(r, not gate.is_tty()):
            return gate.EXIT_NEEDS_ACK
        by = f"ack:MEDIUM:human:{os.environ.get('USER')}"
    else:
        by = "auto:LOW"
    gate.audit(s, "approval-granted", quarantine_id=meta["id"], risk_class=r["risk"]["risk_class"])
    res = gate.install_from_quarantine(s, meta["id"], by, name=a.name,
                                       target_dir=Path(a.target_dir) if a.target_dir else None, force=a.force)
    p(f"\n  INSTALLED -> {res['dest']}  (sha256 {res['sha256']})")
    return gate.EXIT_OK


def cmd_quarantine(a, s):
    sub = a.action or "list"
    if sub == "list":
        items = gate.list_quarantine(s)
        if a.json:
            p(json.dumps(items, indent=2))
            return 0
        if not items:
            p("Quarantine is empty.")
            return 0
        p(f"{'ID':<24} {'STATUS':<15} {'RISK':<9} {'SCORE':>5}  {'SKILL':<24} SOURCE")
        for m in items:
            p(f"{m['id']:<24} {m.get('status', ''):<15} {m.get('risk_class', ''):<9} {m.get('score', ''):>5}  "
              f"{(m.get('skill_name') or '')[:24]:<24} {m.get('source')}")
        return 0
    if not a.id:
        p("Quarantine id required.")
        return gate.EXIT_ERROR
    qdir = gate._qdir(s, a.id)
    meta = gate.read_meta(qdir)
    if sub == "show":
        r = rpt.find(s, meta.get("report_id", "")) if meta.get("report_id") else None
        p(json.dumps(meta, indent=2))
        p(f"\nSnapshot (read-only): {qdir / 'files'}")
        if r:
            p(rpt.render_text(r, color=USE_COLOR))
            p(f"\nHTML report: {s.reports_dir / (r['report_id'] + '.html')}")
        return 0
    if sub == "delete":
        if not gate.is_tty() and not a.yes:
            p("Use --yes to confirm deletion.")
            return gate.EXIT_ERROR
        gate.delete_quarantine(s, meta["id"])
        p(f"Deleted quarantine entry {meta['id']}.")
        return 0
    if sub == "release":
        a.name, a.target_dir, a.force = None, None, False
        a.id = meta["id"]
        return cmd_approve(a, s)
    p(f"Unknown action {sub}")
    return gate.EXIT_ERROR


def cmd_report(a, s):
    if a.id:
        r = rpt.find(s, a.id)
        if not r:
            p("Report not found.")
            return gate.EXIT_ERROR
        if a.json:
            p(json.dumps(r, indent=2, ensure_ascii=False))
        else:
            p(rpt.render_text(r, color=USE_COLOR, max_findings=500))
        if a.open:
            subprocess.run(["open", str(s.reports_dir / f"{r['report_id']}.html")])
        return 0
    reports = rpt.load_all(s)[-a.limit:]
    if not reports:
        p("No reports yet.")
        return 0
    p(f"{'REPORT':<24} {'SKILL':<24} {'RISK':<9} {'SCORE':>5} {'DECISION':<17} {'FINDINGS':>8}  SOURCE")
    for r in reports:
        p(f"{r['report_id']:<24} {r['skill']['name'][:24]:<24} {r['risk']['risk_class']:<9} {r['risk']['score']:>5} "
          f"{r['risk']['decision']:<17} {len(r['findings']):>8}  {r['skill'].get('source')}")
    return 0


def tool_status(s):
    ctx = ScanContext(skill_dir=Path("."), settings=s)
    out = []
    for sc in default_scanners():
        try:
            ok, ver = sc.available(ctx)
        except Exception as e:  # pragma: no cover
            ok, ver = False, str(e)
        out.append({"name": sc.name, "external": sc.external, "status": "available" if ok else "unavailable",
                    "version": ver if ok else None, "note": None if ok else ver})
    return out


def cmd_status(a, s):
    tools = tool_status(s)
    integ = integration.integration_status(s)
    reg = gate.load_registry(s)
    v = gate.verify(s)
    data = {"skillgate_version": __version__, "home": str(s.home), "skills_dir": str(s.skills_dir),
            "tools": tools, "integration": integ, "installed_skills": len(reg["skills"]),
            "quarantine": len(gate.list_quarantine(s)), "verify": {k: len(x) for k, x in v.items()},
            "sandbox_external": s.sandbox_external, "osv_online": s.osv_online}
    if a.json:
        p(json.dumps(data, indent=2))
        return 0
    p(f"Claude Skill Security Gate {__version__}")
    p(f"  Home: {s.home}    Skills dir: {s.skills_dir}")
    p("\nSecurity tools:")
    for t in tools:
        mark = "OK " if t["status"] == "available" else "-- "
        p(f"  {mark} {t['name']:<26} {t['version'] or t['note'] or ''}")
    p(f"\n  External scanners sandboxed (no network): {s.sandbox_external}   OSV online lookups: {s.osv_online}")
    p("\nClaude Code integration:")
    p(f"  settings.json:           {integ['settings_file']}{'  (PARSE ERROR: ' + integ['settings_error'] + ')' if integ['settings_error'] else ''}")
    for ev, ok in integ["hook_events"].items():
        p(f"  hook {ev:<22} {'registered' if ok else 'MISSING'}")
    p(f"  hook script present:     {integ['hook_file_present']}  (matches package: {integ['hook_file_matches_package']})")
    p(f"  permission deny rules:   {len(integ['deny_rules_present'])}/{len(integ['deny_rules_present']) + len(integ['deny_rules_missing'])}")
    p(f"  disableAllHooks:         {integ['disableAllHooks']}")
    p(f"  CLAUDE.md policy:        {integ['claude_md_policy']}")
    p(f"  skillgate on PATH:       {integ['skillgate_on_path']}")
    p(f"\nInstalled via gate: {len(reg['skills'])}   Quarantine: {data['quarantine']}")
    p(f"Integrity: ok {len(v['ok'])}, tampered {len(v['tampered'])}, unregistered {len(v['unregistered'])}, missing {len(v['missing'])}")
    healthy = integ["hooks_registered"] and integ["hook_file_matches_package"] and not integ["disableAllHooks"]
    return 0 if healthy else 2


def cmd_verify(a, s):
    v = gate.verify(s)
    if a.json:
        p(json.dumps(v, indent=2))
    else:
        for x in v["ok"]:
            p(f"  OK          {x['name']:<24} {x['path']}")
        for x in v["tampered"]:
            p(f"  TAMPERED    {x['name']:<24} {x['path']}  {x['diff']}")
        for x in v["unregistered"]:
            p(f"  UNVERIFIED  {Path(x['path']).name:<24} {x['path']}{'  (symlink)' if x['symlink'] else ''}")
        for x in v["missing"]:
            p(f"  MISSING     {x['name']:<24} {x['path']}")
        if not any(v.values()):
            p("  No skills installed.")
    gate.audit(s, "verify", **{k: len(x) for k, x in v.items()})
    return gate.EXIT_INTEGRITY if v["tampered"] or v["unregistered"] else 0


def cmd_uninstall(a, s):
    b = gate.uninstall(s, a.name)
    p(f"Uninstalled {a.name}." + (f" Files moved to {b}" if b else ""))
    return 0


def cmd_dashboard(a, s):
    html = dashboard.build(s, tool_status(s), integration.integration_status(s))
    out = s.home / "dashboard.html"
    out.write_text(html)
    os.chmod(out, 0o600)
    p(f"Dashboard written to {out}")
    if not a.no_open:
        subprocess.run(["open", str(out)])
    return 0


def cmd_integrate(a, s):
    if not gate.is_tty() and not a.yes:
        p("Integration changes ~/.claude/settings.json and CLAUDE.md. Run in a terminal or pass --yes.")
        return gate.EXIT_ERROR
    if a.uninstall:
        res = integration.unintegrate(s)
        gate.audit(s, "unintegrate", result=res)
        p(f"Removed skillgate hooks/permissions/policy. Backups: {res['backups']}")
        p("Restart Claude Code so that the change takes effect.")
        return 0
    res = integration.integrate(s, claude_md=not a.no_claude_md)
    gate.audit(s, "integrate", result=res)
    p(json.dumps(res, indent=2))
    p("Integration installed. Open a new Claude Code session (hooks are also hot-reloaded).")
    return 0


def build_parser():
    ap = argparse.ArgumentParser(prog="skillgate", description="Claude Skill Security Gate – scan, quarantine "
                                 "and install Claude Code skills only after a security review.")
    ap.add_argument("--version", action="version", version=f"skillgate {__version__}")
    ap.add_argument("--no-external", action="store_true", help="only run built-in scanners")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("scan", help="scan a skill without installing it")
    sp.add_argument("source", help="folder, file, .zip/.skill, https git URL or gh:owner/repo[/path][@ref]")
    sp.add_argument("--skill", help="select one skill inside a multi-skill source")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--keep", action="store_true", help="keep quarantine snapshot even if clean")
    sp.add_argument("--osv", action="store_true", help="query api.osv.dev for known vulns (sends package names)")
    sp.set_defaults(fn=cmd_scan)

    ip = sub.add_parser("install", help="scan and install a skill if the risk allows it")
    ip.add_argument("source")
    ip.add_argument("--skill")
    ip.add_argument("--name", help="install under this directory name")
    ip.add_argument("--target-dir", help="skills directory (default ~/.claude/skills; e.g. ./.claude/skills)")
    ip.add_argument("--force", action="store_true", help="replace an existing skill (backup is kept)")
    ip.add_argument("--accept-medium", action="store_true", help="acknowledge MEDIUM warnings")
    ip.add_argument("--allow-high", action="store_true",
                    help="allow HIGH after interactive confirmation in a TTY (human only)")
    ip.add_argument("--osv", action="store_true")
    ip.set_defaults(fn=cmd_install)

    ap_ = sub.add_parser("approve", help="(human) approve and install a quarantined HIGH/MEDIUM skill")
    ap_.add_argument("id")
    ap_.add_argument("--name")
    ap_.add_argument("--target-dir")
    ap_.add_argument("--force", action="store_true")
    ap_.set_defaults(fn=cmd_approve)

    qp = sub.add_parser("quarantine", help="list / show / delete / release quarantined skills")
    qp.add_argument("action", nargs="?", choices=["list", "show", "delete", "release"])
    qp.add_argument("id", nargs="?")
    qp.add_argument("--json", action="store_true")
    qp.add_argument("--yes", action="store_true")
    qp.set_defaults(fn=cmd_quarantine)

    rp = sub.add_parser("report", help="list past scan reports or show one")
    rp.add_argument("id", nargs="?")
    rp.add_argument("--json", action="store_true")
    rp.add_argument("--open", action="store_true", help="open the HTML report")
    rp.add_argument("--limit", type=int, default=50)
    rp.set_defaults(fn=cmd_report)

    st = sub.add_parser("status", help="status of security tools and Claude Code integration")
    st.add_argument("--json", action="store_true")
    st.set_defaults(fn=cmd_status)

    vp = sub.add_parser("verify", help="verify installed skills against their scanned hashes")
    vp.add_argument("--json", action="store_true")
    vp.set_defaults(fn=cmd_verify)

    up = sub.add_parser("uninstall", help="uninstall a skill installed via skillgate (moved to backups)")
    up.add_argument("name")
    up.set_defaults(fn=cmd_uninstall)

    dp = sub.add_parser("dashboard", help="generate the local HTML dashboard")
    dp.add_argument("--no-open", action="store_true")
    dp.set_defaults(fn=cmd_dashboard)

    gp = sub.add_parser("integrate", help="(human) install hooks, permissions and CLAUDE.md policy")
    gp.add_argument("--uninstall", action="store_true")
    gp.add_argument("--no-claude-md", action="store_true")
    gp.add_argument("--yes", action="store_true")
    gp.set_defaults(fn=cmd_integrate)
    return ap


def main(argv=None):
    a = build_parser().parse_args(argv)
    s = load_settings()
    if a.no_external:
        s.use_external = False
    s.ensure_dirs()
    try:
        return a.fn(a, s)
    except (SourceError, gate.GateError) as e:
        p(f"skillgate: error: {e}")
        gate.audit(s, "error", command=a.cmd, error=str(e))
        return gate.EXIT_ERROR
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
