"""Local, static HTML dashboard. No server, no external resources, strict CSP."""
from __future__ import annotations

import datetime as dt
from collections import Counter

from . import report as rpt
from .config import Settings
from .gate import list_quarantine, load_registry, verify
from .report import CLASS_COLORS, CSS, e


def build(settings: Settings, tool_status: list, integ: dict) -> str:
    reports = rpt.load_all(settings)
    reg = load_registry(settings)
    q = list_quarantine(settings)
    v = verify(settings)
    total = len(reports)
    dist = Counter(r["risk"]["risk_class"] for r in reports)
    blocked = sum(1 for r in reports if r["risk"]["decision"] == "BLOCK")
    safe = sum(1 for r in reports if r["risk"]["decision"] == "ALLOW")
    mx = max(dist.values() or [1])
    bars = "".join(
        f"<div style='display:flex;align-items:center;gap:8px;margin:4px 0'><div style='width:80px'>{c}</div>"
        f"<div style='flex:1;background:var(--line);border-radius:4px'><div style='width:{100 * dist.get(c, 0) / mx:.0f}%;"
        f"background:{CLASS_COLORS[c]};height:14px;border-radius:4px'></div></div><div style='width:30px;text-align:right'>{dist.get(c, 0)}</div></div>"
        for c in ("LOW", "MEDIUM", "HIGH", "CRITICAL"))
    hist = "".join(
        f"<tr><td class='mono'>{e(r['report_id'])}</td><td>{e(r['skill']['name'])}</td><td class='mono'>{e(r['skill'].get('source'))}</td>"
        f"<td><span class='badge' style='background:{CLASS_COLORS[r['risk']['risk_class']]}'>{r['risk']['risk_class']}</span> {r['risk']['score']}</td>"
        f"<td>{e(r['risk']['decision'])}</td><td>{len(r['findings'])}</td>"
        f"<td><a href='reports/{e(r['report_id'])}.html'>open</a></td></tr>" for r in reversed(reports[-200:]))
    top = Counter()
    for r in reports:
        for f in r["findings"]:
            if f["severity"] in ("high", "critical"):
                top[(f["rule_id"], f["title"])] += 1
    toprows = "".join(f"<tr><td class='mono'>{e(k[0])}</td><td>{e(k[1])}</td><td>{n}</td></tr>" for k, n in top.most_common(15))
    tools = "".join(f"<tr><td>{e(t['name'])}</td><td>{e(t['status'])}</td><td>{e(t.get('version'))}</td></tr>" for t in tool_status)
    qrows = "".join(f"<tr><td class='mono'>{e(m['id'])}</td><td>{e(m.get('skill_name'))}</td><td>{e(m.get('status'))}</td>"
                    f"<td>{e(m.get('risk_class'))}</td><td class='mono'>{e(m.get('source'))}</td></tr>" for m in q)
    inst = "".join(f"<tr><td>{e(s['name'])}</td><td class='mono'>{e(s['path'])}</td><td>{e(s['risk_class'])}</td>"
                   f"<td class='mono'>{e(s['sha256'][:16])}…</td><td>{e(s['installed_at'])}</td></tr>" for s in reg["skills"].values())
    integ_rows = "".join(f"<tr><td>{e(k)}</td><td class='mono'>{e(v_)}</td></tr>" for k, v_ in integ.items())
    vr = f"ok {len(v['ok'])} · tampered {len(v['tampered'])} · unregistered {len(v['unregistered'])} · missing {len(v['missing'])}"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Skillgate Dashboard</title><style>{CSS}</style></head><body><main>
<div class="card"><h1>Claude Skill Security Gate</h1><div class="k">Generated {e(dt.datetime.now().isoformat(timespec='seconds'))} · local file, no network access</div></div>
<div class="card grid">
<div><div class="k">Skills scanned</div><div class="v">{total}</div></div>
<div><div class="k">Clean (ALLOW)</div><div class="v">{safe}</div></div>
<div><div class="k">Blocked</div><div class="v">{blocked}</div></div>
<div><div class="k">In quarantine</div><div class="v">{len(q)}</div></div>
<div><div class="k">Installed via gate</div><div class="v">{len(reg['skills'])}</div></div>
<div><div class="k">Integrity check</div><div class="v" style="font-size:14px">{e(vr)}</div></div>
</div>
<div class="card"><h2>Risk distribution</h2>{bars}</div>
<div class="card"><h2>Scan history</h2><div class="table-wrap"><table><tr><th>Report</th><th>Skill</th><th>Source</th><th>Risk</th><th>Decision</th><th>Findings</th><th></th></tr>{hist or '<tr><td colspan=7>No scans yet</td></tr>'}</table></div></div>
<div class="card"><h2>Most frequent high/critical issues</h2><div class="table-wrap"><table><tr><th>Rule</th><th>Issue</th><th>Count</th></tr>{toprows or '<tr><td colspan=3>None</td></tr>'}</table></div></div>
<div class="card"><h2>Quarantine</h2><div class="table-wrap"><table><tr><th>ID</th><th>Skill</th><th>Status</th><th>Risk</th><th>Source</th></tr>{qrows or '<tr><td colspan=5>Empty</td></tr>'}</table></div></div>
<div class="card"><h2>Installed skills</h2><div class="table-wrap"><table><tr><th>Name</th><th>Path</th><th>Risk</th><th>SHA-256</th><th>Installed</th></tr>{inst or '<tr><td colspan=5>None</td></tr>'}</table></div></div>
<div class="card"><h2>Security tools</h2><div class="table-wrap"><table><tr><th>Scanner</th><th>Status</th><th>Version</th></tr>{tools}</table></div></div>
<div class="card"><h2>Claude Code integration</h2><div class="table-wrap"><table>{integ_rows}</table></div></div>
</main></body></html>"""
