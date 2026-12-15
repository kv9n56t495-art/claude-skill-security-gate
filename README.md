# Claude Skill Security Gate (`skillgate`)

Scans **Claude Code skills** before they are installed. Every skill is first copied into quarantine,
checked by six built-in and up to six external static scanners, scored from 0 to 100, and only
installed if it is safe enough. Claude Code hooks stop Claude from installing skills around the gate
and from running skills whose files changed after the scan.

> A clean scan is **not a guarantee of safety**. Static analysis can be evaded. Always read a skill's
> `SKILL.md` yourself before you use it.

Independent community project, not affiliated with or endorsed by Anthropic.

## Requirements

- macOS on Apple Silicon (Intel is supported by the scripts but untested). Linux and Windows are not supported.
- Claude Code 2.1.295 or newer
- No admin rights needed, about 1.5 GB of disk space for the scanners

## Install

Clone this repository, open a terminal in its folder and run these two scripts yourself:

```bash
./scripts/install_tools.sh
```

```bash
./scripts/deploy.sh
```

Then restart Claude Code. The scripts change `~/.claude/settings.json` and `~/.claude/CLAUDE.md`
(backups are made first). **Skills you already have are blocked until you register them**: see
[INSTALLATION.md](INSTALLATION.md), which also covers updating and uninstalling.

## Use

In Claude Code, just say "install the skill X". In the terminal:

```bash
skillgate scan gh:anthropics/skills/skills/pdf      # check only
skillgate install ./my-skill                        # check + install
skillgate quarantine                                # list the quarantine
skillgate status                                    # tools + Claude Code integration
skillgate verify                                    # compare installed skills with their hashes
skillgate dashboard                                 # local HTML dashboard
```

Sources: local folder, single `SKILL.md`/`.md` file, `.zip`/`.skill`,
`https://github.com/<owner>/<repo>[/tree/<ref>/<path>]`, `gh:owner/repo[/path][@ref]`
(https only; github.com, gitlab.com, codeberg.org).

## Decisions

| Class | Score | Behaviour |
|---|---|---|
| LOW | 0–14 | installed |
| MEDIUM | 15–34 | warning, needs confirmation |
| HIGH | 35–59 | **blocked**; you can approve it in the terminal or in the chat |
| CRITICAL | 60–100 | **blocked**; same approval as HIGH, strongly discouraged |

When a skill is blocked, Claude shows you the findings and offers "Approve" or "Keep in quarantine".
HIGH and CRITICAL also need a click in a native macOS dialog.

One blocking finding (SSH key access, prompt injection, exfiltration endpoint, symlink out of the
skill, skill-defined hooks, …) blocks the skill **regardless of its score**. If a built-in scanner
fails, the skill is blocked too.

Exit codes: `0` ok · `1` error · `3` blocked · `4` approval needed (HIGH) · `5` confirmation needed (MEDIUM) · `6` integrity problem.

## Privacy

Skills are scanned on your Mac. External scanners run without network access; no API key is needed
and nothing is uploaded. Only the optional `--osv` flag sends package names and versions to
api.osv.dev. Reports and logs stay in `~/.skillgate` and contain local paths, so check them before
sharing.

## Documentation

- [INSTALLATION.md](INSTALLATION.md): install, update, uninstall
- [docs/USAGE.md](docs/USAGE.md): scanning, approving, investigating blocked skills
- [SECURITY.md](SECURITY.md): security model and **known limitations**
- [ARCHITECTURE.md](ARCHITECTURE.md): modules, data flow, scoring
- [docs/TOOLS.md](docs/TOOLS.md): external scanners
- [examples/reports](examples/reports): example reports for the inert [test skills](tests/fixtures/skills)
- [CHANGELOG.md](CHANGELOG.md)

## Development

After `install_tools.sh`:

```bash
~/.local/bin/uv venv --python 3.12 .venv
VIRTUAL_ENV=.venv ~/.local/bin/uv pip install -e ".[test]"
.venv/bin/python -m pytest -q
```

The skills in `tests/fixtures` imitate malware on purpose. They are inert test data: never run them.

## License

[MIT](LICENSE)
