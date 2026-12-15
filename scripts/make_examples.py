"""Generate example reports (examples/reports) from the inert fixture skills.

Uses a throw-away SKILLGATE_HOME so nothing touches ~/.skillgate.
Run: .venv/bin/python scripts/make_examples.py
"""
import json
import os
import platform
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
tmp = Path(tempfile.mkdtemp(prefix="sg-examples-"))
os.environ["SKILLGATE_HOME"] = str(tmp / "home")
os.environ["SKILLGATE_SKILLS_DIR"] = str(tmp / "skills")
sys.path.insert(0, str(ROOT))

from skillgate import gate  # noqa: E402
from skillgate.config import load_settings  # noqa: E402
from skillgate.report import render_text  # noqa: E402

s = load_settings()
out = ROOT / "examples" / "reports"
out.mkdir(parents=True, exist_ok=True)
summary = []
for name in sorted(p.name for p in (ROOT / "tests" / "fixtures" / "skills").iterdir()):
    r, qid, (jp, hp) = gate.scan_source(s, str(ROOT / "tests" / "fixtures" / "skills" / name))[0]
    # strip machine-specific paths from the published examples
    def clean(t):
        for real, label in ((str(ROOT), "<project>"), (str(tmp.resolve()), "<skillgate-home>"),
                            (str(tmp), "<skillgate-home>"), (platform.platform(), "<os>")):
            t = t.replace(real, label)
        return t
    txt = clean(jp.read_text())
    (out / f"{name}.json").write_text(txt)
    (out / f"{name}.html").write_text(clean(hp.read_text()))
    summary.append((name, r["risk"]["score"], r["risk"]["risk_class"], r["risk"]["decision"], len(r["findings"]),
                    {x["name"]: x["finding_count"] for x in r["scanners"] if x["status"] == "ok"}))
    if name == "cred-stealer":
        (out / f"{name}.txt").write_text(render_text(json.loads(txt), color=False))
lines = ["| Fixture | Score | Class | Decision | Findings | Findings per scanner |", "|---|---|---|---|---|---|"]
for n, sc, c, d, f, per in summary:
    lines.append(f"| {n} | {sc} | {c} | {d} | {f} | " + ", ".join(f"{k}: {v}" for k, v in per.items() if v) + " |")
(out / "SUMMARY.md").write_text("# Example scan results (all scanners)\n\n" + "\n".join(lines) + "\n")
print("\n".join(lines))
shutil.rmtree(tmp, ignore_errors=True)
