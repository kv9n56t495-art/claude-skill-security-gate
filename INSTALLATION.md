# Installation

macOS only (tested on Apple Silicon). **No admin rights needed.** Read both scripts before you run them.

## What is installed where

| Path | Content |
|---|---|
| `~/.local/bin/uv`, `~/.local/bin/gitleaks` | release binaries, SHA-256 checked |
| `~/.local/bin/skillgate` | symlink to `~/.skillgate/venv/bin/skillgate` |
| `~/.skillgate/python/` | Python 3.12 (python-build-standalone, via uv) |
| `~/.skillgate/venv/` | the gate itself + yara-python |
| `~/.skillgate/tools/{cisco,skillspector,semgrep}/` | one isolated venv per external scanner |
| `~/.skillgate/hook/skillgate_hook.py` | read-only copy of the hook script |
| `~/.skillgate/{quarantine,reports,logs,backups,staging}/` | runtime data (mode 0700) |
| `~/.skillgate/registry.json` | installed skills + hashes |
| `~/.claude/settings.json` | hooks + permission rules (backed up to `~/.skillgate/backups/`) |
| `~/.claude/CLAUDE.md` | security policy for Claude (between markers, backed up) |

## Install

In the folder of the cloned repository:

```bash
./scripts/install_tools.sh
```

```bash
./scripts/deploy.sh
```

`install_tools.sh` downloads uv and gitleaks from their official GitHub releases, checks the SHA-256
sums and installs the Python scanners in pinned versions from PyPI. `deploy.sh` runs the tests,
installs the gate, links `skillgate` and sets up the Claude Code integration. It only runs in an
interactive terminal, so that Claude cannot run it. Restart Claude Code afterwards.

If `skillgate` is not found, add `~/.local/bin` to your `PATH`:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
```

### Register the skills you already have

From now on Claude may only run skills that went through the gate. `skillgate verify` lists the ones
that are not registered yet as `UNVERIFIED`. Scan and register each of them in place:

```bash
skillgate install ~/.claude/skills/<name> --force
```

The previous copy is moved to `~/.skillgate/backups/`. Plugin skills are not affected.

### Optional: ClamAV

`clamscan` is picked up automatically if it is installed, for example with `brew install clamav`.
Create `freshclam.conf` from the sample file and run `freshclam` once to load the signatures.

## Update

Pull the new version, then run both scripts again and check `skillgate status`. To use newer
scanner versions, change the version variables at the top of `scripts/install_tools.sh`.

Claude is deliberately not allowed to change `~/.skillgate` or `~/.claude/settings.json`, so updates
are always something you do yourself.

## Uninstall

```bash
skillgate integrate --uninstall
```

This removes the gate's hooks, permission rules and the CLAUDE.md block, after making backups.
Restart Claude Code. Your installed skills stay. Afterwards you can delete `~/.skillgate` and
`~/.local/bin/skillgate`.
