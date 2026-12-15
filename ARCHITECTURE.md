# Architecture

```
 source (folder | file | ZIP | https git | gh:)
        │  sources.py  – acquire(): staging 0700, ZIP/git hardening, size limits
        ▼
 ~/.skillgate/staging/acq-*/src          (temporary, deleted)
        │  gate.quarantine_skill(): copy a read-only snapshot (0400/0500)
        ▼
 ~/.skillgate/quarantine/<id>/files      ◄── only this is scanned AND installed
        │  engine.scan_dir()
        │    ├─ builtin-patterns / -prompt-injection / -manifest / -python-ast /
        │    │  -obfuscation / -dependencies           (mandatory, fail closed)
        │    └─ yara · semgrep · gitleaks · cisco · skillspector · clamav
        │       (external.py: sandbox-exec without network, minimal environment)
        │  scoring.py: dedupe → correlation → score → class → decision
        ▼
 report.py: ~/.skillgate/reports/<id>.json + .html (CSP: default-src 'none')
        │
        ▼  cli.py: ALLOW | WARN (confirm) | REQUIRE_APPROVAL | BLOCK
 gate.install_from_quarantine():
        hash(snapshot) == hash(report) → copy to <skills>/.skillgate-tmp-*
        → normalise modes → check hash → atomic rename → check hash
        → registry.json + audit.jsonl
```

## Modules

| File | Purpose |
|---|---|
| `skillgate/config.py` | paths and settings (`~/.skillgate/config.json`, environment variables for tests) |
| `skillgate/sources.py` | safe fetching of sources, skill detection (`SKILL.md`) |
| `skillgate/hashing.py` | deterministic tree hash (path + SHA-256 per file, symlink targets) |
| `skillgate/scanners/*.py` | scanners with the common interface `Scanner.run(ctx) -> ScannerResult` |
| `skillgate/scoring.py` | weights, severity floors, correlation, decision |
| `skillgate/engine.py` | runs the scanners and builds the report |
| `skillgate/gate.py` | quarantine, installation, registry, verify, audit log |
| `skillgate/integration.py` | hooks, permission rules, CLAUDE.md policy (with backups) |
| `skillgate/hook/skillgate_hook.py` | standalone hook (standard library only) |
| `skillgate/dashboard.py` | static local HTML dashboard |
| `skillgate/cli.py` | command line interface |
| `skillgate/rules/` | own YARA and Semgrep rules |

## Scoring

- Weights: info 0 · low 3 · medium 15 · high 35 · critical 60
- Repeated hits of the same rule count half each time (×0.5ⁿ).
- Several scanners at the same place (file + line): the strongest finding counts fully, others 25 %.
- Floors: one critical finding → CRITICAL, one high finding → at least HIGH.
- One blocking finding → CRITICAL + BLOCK.
- Correlation (built-in scanners only): credential access and network in one file → blocking CRITICAL
  finding; obfuscation and code execution in one file → HIGH.

## Add a scanner

Derive from `Scanner` (built-in) or `ExternalScanner`, return a list of `Finding` from `scan(ctx)`, and
add the class to `engine.default_scanners()`. Always start external tools with `run_tool()`
(sandbox and minimal environment).

## Hook decisions

`PreToolUse` returns `permissionDecision` = `deny` or `ask`, or nothing (the normal permission check
applies). All decisions are logged to `~/.skillgate/logs/hook.jsonl`. `~/.skillgate/hook-policy.json`
sets `plugin_skills`, `unknown_skills`, `synced_skills` and `unverified_skills` to `allow`, `ask` or `deny`.
