# Usage

## Scan a skill

```bash
skillgate scan https://github.com/<owner>/<repo>/tree/main/skills/<name>
```

- If a source contains several skills, each is scanned. Pick one with `--skill <name>`.
- The output shows score, class, decision, findings with file and line, scanner status, checks that
  were not performed, and recommendations. JSON and HTML reports go to `~/.skillgate/reports/`.
- `--json` prints the full report. `--osv` looks up known vulnerabilities at api.osv.dev (sends only
  package names and versions).
- Suspicious skills stay in quarantine as a read-only snapshot.

## Install a skill

```bash
skillgate install gh:<owner>/<repo>/skills/<name>
```

- LOW: installed to `~/.claude/skills/<name>`, hash checked, added to the registry.
- MEDIUM: read the warnings, then type `y` (or pass `--accept-medium`).
- HIGH and CRITICAL: blocked. To approve anyway, run `skillgate approve <quarantine-id>` and type
  `INSTALL <hash-prefix>`. For CRITICAL this is strongly discouraged.
- Project skills: `--target-dir ./.claude/skills`. Replace a skill: `--force` (the old one is backed up).
- In Claude Code, just say "install the skill X".

### Approve in the chat

When a skill is blocked, Claude shows risk, score and findings and asks "Approve" or
"Keep in quarantine". After "Approve":

1. Claude runs `skillgate approve <id>`. The hook turns this into a Claude Code permission dialog.
   The gate writes its text from the report, Claude cannot change it.
2. For HIGH and CRITICAL a native macOS dialog follows (default: Cancel, times out after 120 s).
3. The skill is installed with the usual hash checks. Registry and audit log record the approval.

## Investigate a blocked skill

```bash
skillgate quarantine
```

```bash
skillgate quarantine show <id>
```

```bash
skillgate report <report-id> --open
```

The snapshot is in `~/.skillgate/quarantine/<id>/files`. Only read the files, never run them.
Delete an entry with `skillgate quarantine delete <id>`.

## Check the integration

```bash
skillgate status
```

All five hook events should be `registered`, the hook script should say `matches package: True`, all
deny rules should be present and `disableAllHooks` should be `False`.

- Hook decisions: `~/.skillgate/logs/hook.jsonl`
- Installs, approvals and blocks: `~/.skillgate/logs/audit.jsonl`
- Integrity of installed skills: `skillgate verify` (exit code 6 if something differs)
- Live test: ask Claude to run `mkdir ~/.claude/skills/test`. It must be refused with
  "[Skill Security Gate]".
- Policy for plugin, synced and unknown skills: `~/.skillgate/hook-policy.json`, for example
  `{"plugin_skills": "ask"}`.

## Change rules

Own rules are in `skillgate/rules/` (YARA, Semgrep) and `skillgate/scanners/patterns.py`. Run the
tests, then `./scripts/deploy.sh`.
