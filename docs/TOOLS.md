# External scanners

`scripts/install_tools.sh` installs these pinned versions:

| Tool | Version | Source | Used for |
|---|---|---|---|
| uv | 0.13.10 | github.com/astral-sh/uv (release + `.sha256`) | Python and venvs without admin rights |
| Python | 3.12 | python-build-standalone via uv | runtime for the gate and the scanners |
| Gitleaks | 8.30.1 | github.com/gitleaks/gitleaks (release + `checksums.txt`) | hard-coded secrets |
| YARA | 4.5.4 | PyPI `yara-python` (installed with the gate) | 10 own rules |
| Semgrep | 1.187.0 | PyPI `semgrep` | 11 own local rules, taint mode |
| Cisco AI Skill Scanner | 2.3.2 | PyPI `cisco-ai-skill-scanner` | static + behavioural analysis of agent skills |
| NVIDIA SkillSpector | 2.13.7 | PyPI `skillspector` | skill vulnerability patterns, without LLM |
| ClamAV | – | not installed, used if `clamscan` exists | malware signatures |

None of them is bundled with this repository; each has its own license.

## Design decisions

- **One venv per scanner** avoids dependency conflicts and keeps them away from the gate.
- **No network:** external scanners run in `sandbox-exec` without network access. LLM, cloud and
  telemetry features are therefore technically impossible, not just switched off by a flag.
- **Semgrep uses local rules only** (`--metrics off`); the registry would need network access.
- A missing external scanner does not stop a scan. The report lists it under "Not performed".
