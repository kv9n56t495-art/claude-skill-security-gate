# Security

## Report a vulnerability

Please do not open a public issue for a bypass of the gate. Use "Report a vulnerability" in the
Security tab of this repository.

## Threat model

An attacker publishes a skill (GitHub, ZIP, marketplace) that

- runs malicious code (dropper, reverse shell, persistence),
- steals credentials, SSH keys, browser cookies or environment variables,
- manipulates Claude by prompt injection (including hidden Unicode instructions),
- avoids its own check (skill hooks, `disableAllHooks`, changed settings, changes after the scan),
- attacks through dependencies (typosquatting, git/URL packages, foreign indexes, npm lifecycle scripts).

## Controls

| Control | Tested by |
|---|---|
| Sources are only fetched into an isolated staging directory (0700). Nothing from a skill is executed. | `test_zip_*` |
| ZIP: protection against path traversal, absolute paths and zip bombs; symlinks are reported, not unpacked | `test_zip_slip_rejected`, `test_zip_bomb_limit`, `test_zip_symlink_not_materialised_and_flagged` |
| Git: https and allow-listed hosts only, no embedded credentials; hooks, LFS, submodules, credential helpers and other protocols disabled | `test_git_source_*` |
| A **read-only snapshot** in quarantine is scanned, and the **same** snapshot is installed | `test_quarantine_snapshot_is_readonly` |
| The tree hash is checked before copying, after copying and after the atomic rename | `test_low_installs_and_hash_matches`, `test_tampered_quarantine_refused` |
| HIGH and CRITICAL are blocked. Approval needs a typed code in a terminal or a click in the macOS dialog. `--allow-high` never releases CRITICAL. | `test_high_*`, `test_critical_*`, `test_gui_confirm_parses_osascript` |
| Exactly `skillgate approve <id>` becomes a Claude Code permission dialog; anything appended to it is denied | `test_approve_becomes_permission_dialog`, `test_bash_denied` |
| A failed built-in scanner blocks the skill (fail closed) | `test_failed_mandatory_scanner_blocks` |
| External scanners run in `sandbox-exec` **without network**, may only write to their work directory and the system temp directories, and get a minimal environment | `test_external_sandbox_blocks_network` |
| A skill cannot hide code from Semgrep (`.semgrepignore`, `tests/` folders) | `test_semgrep_ignore_files_cannot_hide_code` |
| Known token formats are redacted in findings | `test_secrets_are_redacted_in_findings` |
| PreToolUse hook: no writes to skill, command, agent, plugin and hook directories, Claude settings, MCP config or `~/.skillgate`; no third-party installers, no `curl … \| sh` | `test_hook.py` |
| On every skill call by Claude the hook checks registration and hash | `test_skill_invocation_*` |
| SessionStart warns about unverified skills; UserPromptExpansion, PreSkillShellCommand and ConfigChange block typed unverified skills, dangerous `!` commands and removal of the hooks | `test_hook.py` |
| `permissions.deny` rules as a second, independent layer | `test_integrate_*` |
| Internal hook errors lead to `ask`, never to `allow`; a crashed or missing hook blocks the call (`onFailure: block`) | `test_e2e_garbage_input_does_not_crash` |

## Known limitations

1. **Hooks only see Claude's tool calls.** What you or other programs do is not intercepted. The hash
   check on every skill call, the SessionStart warning and `skillgate verify` are the safety net.
2. **The Bash analysis is heuristic.** Obfuscated paths, Base64 or assembled strings can get past it.
   The hash check still blocks the skill when Claude calls it, but the files are then on disk and the
   skill's description can appear in the context.
3. **Plugin skills** (`plugin:skill`) are not scanned, because Claude Code manages them. Default policy:
   allow and log. Change it in `~/.skillgate/hook-policy.json`.
4. **Skills synced from claude.ai** are not scanned either; the default policy is `ask`.
5. **Static analysis only.** Skills are never executed, and LLM analysis and VirusTotal are off for
   privacy reasons.
6. **Prompt injection detection is pattern based** (English and German). Rephrased attacks or other
   languages can go unnoticed. Always read `SKILL.md` yourself.
7. **Supply chain of the tools:** the checksums of uv and gitleaks come from the same GitHub release, so
   they do not protect against a compromised release. PyPI packages are pinned by version, not by hash.
8. **You can switch the protection off yourself.** That is intended.
9. **Side effect:** Claude can no longer edit `~/.claude/settings.json`, skills or `~/.skillgate`, even if
   you ask it to. Commands that only *mention* protected paths are sometimes blocked as well.
10. **Chat approval:** Claude could in theory skip the question in the chat. Binding are the permission
    dialog of the hook and, for HIGH and CRITICAL, the macOS dialog. It is not confirmed that the
    permission dialog appears in auto and bypass permission modes. An obfuscated call can avoid it;
    MEDIUM would then be installed without a click (as with `--accept-medium`). Never give Claude
    computer-use access to the macOS dialog, or it could click "Approve" itself.
11. **Gitleaks honours exceptions inside a skill** (`gitleaks:allow` comments, `.gitleaks.toml`,
    `.gitleaksignore`). The built-in patterns still report the common token formats.
12. **Not confirmed in a live session** (automated tests only): the UserPromptExpansion and
    PreSkillShellCommand hooks.
