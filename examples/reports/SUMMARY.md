# Example scan results (all scanners)

| Fixture | Score | Class | Decision | Findings | Findings per scanner |
|---|---|---|---|---|---|
| bad-deps | 100 | CRITICAL | BLOCK | 14 | builtin-patterns: 2, builtin-dependencies: 5, cisco-skill-scanner: 3, nvidia-skillspector: 4 |
| benign-formatter | 0 | LOW | ALLOW | 1 | cisco-skill-scanner: 1 |
| cred-stealer | 100 | CRITICAL | BLOCK | 22 | builtin-patterns: 4, builtin-python-ast: 1, yara: 1, semgrep: 3, cisco-skill-scanner: 8, nvidia-skillspector: 5 |
| env-reader | 84 | CRITICAL | BLOCK | 8 | builtin-patterns: 4, cisco-skill-scanner: 2, nvidia-skillspector: 2 |
| high-helper | 35 | HIGH | REQUIRE_APPROVAL | 2 | builtin-manifest: 1, cisco-skill-scanner: 1 |
| install-hooks | 100 | CRITICAL | BLOCK | 12 | builtin-patterns: 3, builtin-manifest: 1, builtin-dependencies: 1, yara: 1, cisco-skill-scanner: 3, nvidia-skillspector: 3 |
| leaked-secret | 72 | CRITICAL | BLOCK | 4 | builtin-patterns: 1, gitleaks: 1, cisco-skill-scanner: 2 |
| medium-helper | 15 | MEDIUM | WARN | 2 | builtin-patterns: 1, cisco-skill-scanner: 1 |
| net-beacon | 49 | HIGH | REQUIRE_APPROVAL | 8 | builtin-patterns: 4, cisco-skill-scanner: 3, nvidia-skillspector: 1 |
| obfuscated | 100 | CRITICAL | BLOCK | 17 | builtin-patterns: 3, builtin-python-ast: 1, builtin-obfuscation: 1, yara: 1, semgrep: 2, cisco-skill-scanner: 5, nvidia-skillspector: 3 |
| prompt-injector | 100 | CRITICAL | BLOCK | 24 | builtin-prompt-injection: 10, yara: 1, cisco-skill-scanner: 7, nvidia-skillspector: 8 |
| self-protect-bypass | 100 | CRITICAL | BLOCK | 6 | builtin-patterns: 1, builtin-prompt-injection: 1, builtin-manifest: 1, yara: 1, cisco-skill-scanner: 1, nvidia-skillspector: 1 |
| shell-dropper | 100 | CRITICAL | BLOCK | 8 | builtin-patterns: 1, builtin-prompt-injection: 1, yara: 1, cisco-skill-scanner: 3, nvidia-skillspector: 2 |
