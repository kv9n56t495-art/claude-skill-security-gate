"""Report persistence (JSON + self-contained HTML) and terminal rendering."""
from __future__ import annotations

import html
import json
import os
from pathlib import Path

from .config import Settings

CLASS_COLORS = {"LOW": "#1f9d55", "MEDIUM": "#b7791f", "HIGH": "#dd6b20", "CRITICAL": "#c53030"}
SEV_COLORS = {"critical": "#c53030", "high": "#dd6b20", "medium": "#b7791f", "low": "#2b6cb0", "info": "#718096"}


def save(report: dict, settings: Settings) -> tuple:
    settings.ensure_dirs()
    base = settings.reports_dir / report["report_id"]
    jp, hp = base.with_suffix(".json"), base.with_suffix(".html")
    jp.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    hp.write_text(render_html(report))
    for p in (jp, hp):
        os.chmod(p, 0o600)
    return jp, hp


def load_all(settings: Settings) -> list:
    out = []
    if not settings.reports_dir.exists():
        return out
    for p in sorted(settings.reports_dir.glob("*.json")):
        try:
            out.append(json.loads(p.read_text()))
        except (OSError, ValueError):
            continue
    return out


def find(settings: Settings, rid: str):
    for p in settings.reports_dir.glob(f"{rid}*.json"):
        return json.loads(p.read_text())
    return None


def e(x) -> str:
    return html.escape("" if x is None else str(x), quote=True)


CSS = """
:root{--bg:#f7f7f8;--card:#fff;--fg:#1a202c;--muted:#5a6475;--line:#e2e8f0}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--card:#1d2026;--fg:#e6e8eb;--muted:#9aa3b2;--line:#2d323b}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 20px;margin:0 0 16px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:0 0 12px}
.badge{display:inline-block;padding:2px 10px;border-radius:99px;color:#fff;font-weight:600;font-size:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.k{color:var(--muted);font-size:12px}.v{font-size:18px;font-weight:600;word-break:break-all}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:6px 8px;border-top:1px solid var(--line);vertical-align:top}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;word-break:break-all}
.table-wrap{overflow-x:auto}ul{margin:0;padding-left:20px}
"""


def render_html(r: dict) -> str:
    risk = r["risk"]
    cls = risk["risk_class"]
    rows = []
    for f in r["findings"]:
        rows.append(
            f"<tr><td><span class='badge' style='background:{SEV_COLORS[f['severity']]}'>{e(f['severity'])}</span>"
            f"{' <b>BLOCK</b>' if f.get('blocking') else ''}</td><td><b>{e(f['title'])}</b><br><span class='k'>{e(f['rule_id'])}"
            f" · {e(f['category'])} · {e(f['scanner'])}</span>{('<br>' + e(f['description'])) if f.get('description') else ''}</td>"
            f"<td class='mono'>{e(f.get('file'))}{(':' + str(f['line'])) if f.get('line') else ''}</td>"
            f"<td class='mono'>{e(f.get('evidence'))}</td></tr>")
    scanners = "".join(
        f"<tr><td>{e(s['name'])}</td><td>{e(s['status'])}</td><td>{e(s.get('version'))}</td>"
        f"<td>{s.get('finding_count', 0)}</td><td>{e(s.get('message'))}</td></tr>" for s in r["scanners"])
    np_ = "".join(f"<li><b>{e(n['check'])}</b> ({e(n['status'])}): {e(n['reason'])}</li>" for n in r["not_performed"])
    recs = "".join(f"<li>{e(x)}</li>" for x in r["recommendations"])
    reasons = "".join(f"<li>{e(x)}</li>" for x in risk["reasons"])
    sk = r["skill"]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Skillgate Report</title><style>{CSS}</style></head><body><main>
<div class="card"><h1>{e(sk.get('name'))} <span class="badge" style="background:{CLASS_COLORS[cls]}">{cls}</span></h1>
<div class="k">Report {e(r['report_id'])} · {e(r['generated_at'])} · skillgate {e(r['skillgate_version'])}</div></div>
<div class="card grid">
<div><div class="k">Risk score</div><div class="v">{risk['score']}/100</div></div>
<div><div class="k">Decision</div><div class="v">{e(risk['decision'])}</div></div>
<div><div class="k">Findings</div><div class="v">{len(r['findings'])}</div></div>
<div><div class="k">Files</div><div class="v">{r['file_count']}</div></div>
<div style="grid-column:1/-1"><div class="k">SHA-256 (tree)</div><div class="mono">{e(r['sha256'])}</div></div>
<div style="grid-column:1/-1"><div class="k">Origin</div><div class="mono">{e(sk.get('source'))} · {e(sk.get('origin_url'))} {('@ ' + e(sk.get('commit'))) if sk.get('commit') else ''}</div></div>
</div>
<div class="card"><h2>Reasoning</h2><ul>{reasons}</ul></div>
<div class="card"><h2>Recommendations</h2><ul>{recs}</ul></div>
<div class="card"><h2>Findings</h2><div class="table-wrap"><table><tr><th>Severity</th><th>Issue</th><th>Location</th><th>Evidence</th></tr>{''.join(rows) or '<tr><td colspan=4>No findings</td></tr>'}</table></div></div>
<div class="card"><h2>Scanners</h2><div class="table-wrap"><table><tr><th>Scanner</th><th>Status</th><th>Version</th><th>Findings</th><th>Note</th></tr>{scanners}</table></div></div>
<div class="card"><h2>Checks not performed</h2><ul>{np_}</ul></div>
<div class="card k">{e(r['disclaimer'])}</div>
</main></body></html>"""


C = {"LOW": "\033[32m", "MEDIUM": "\033[33m", "HIGH": "\033[38;5;208m", "CRITICAL": "\033[31m",
     "critical": "\033[31m", "high": "\033[38;5;208m", "medium": "\033[33m", "low": "\033[34m", "info": "\033[90m"}
RST = "\033[0m"


def _c(s, key, color):
    return f"{C.get(key, '')}{s}{RST}" if color else s


def render_text(r: dict, color: bool = True, max_findings: int = 40) -> str:
    risk = r["risk"]
    lines = [
        "",
        f"  Skill:     {r['skill'].get('name')}",
        f"  Source:    {r['skill'].get('source')}  ({r['skill'].get('kind')})",
        f"  Origin:    {r['skill'].get('origin_url') or '-'}" + (f" @ {r['skill']['commit']}" if r['skill'].get('commit') else ""),
        f"  SHA-256:   {r['sha256']}",
        f"  Files:     {r['file_count']}",
        f"  Risk:      {_c(str(risk['score']) + '/100  ' + risk['risk_class'], risk['risk_class'], color)}",
        f"  Decision:  {_c(risk['decision'], risk['risk_class'], color)}"
        + ("" if risk["complete"] else "  (scan INCOMPLETE)"),
        "",
        "  Reasoning:",
        *[f"    - {x}" for x in risk["reasons"]],
        "",
        f"  Findings ({len(r['findings'])}):",
    ]
    for f in r["findings"][:max_findings]:
        loc = f"{f.get('file') or ''}{':' + str(f['line']) if f.get('line') else ''}"
        lines.append(f"    [{_c(f['severity'].upper(), f['severity'], color)}]{' [BLOCK]' if f.get('blocking') else ''} "
                     f"{f['title']}  ({f['rule_id']}, {f['scanner']})  {loc}")
        if f.get("evidence"):
            ev = f["evidence"].replace("\n", " ")[:140]
            lines.append(f"        > {ev}")
    if len(r["findings"]) > max_findings:
        lines.append(f"    ... {len(r['findings']) - max_findings} more (see HTML/JSON report)")
    lines.append("")
    lines.append("  Scanners:")
    for s in r["scanners"]:
        lines.append(f"    {s['name']:<26} {s['status']:<12} {s.get('finding_count', 0):>3} findings  {s.get('message') or ''}"[:160])
    lines.append("")
    lines.append("  Not performed:")
    for n in r["not_performed"]:
        lines.append(f"    - {n['check']}: {n['status']}")
    lines.append("")
    lines.append("  Recommendations:")
    for x in r["recommendations"]:
        lines.append(f"    - {x}")
    lines.append("")
    lines.append("  " + r["disclaimer"])
    return "\n".join(lines)
