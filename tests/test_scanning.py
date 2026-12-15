"""Unit tests: scanners, scoring and classification of the fixture skills."""
import pytest

from conftest import FIX
from skillgate import engine
from skillgate.models import Finding
from skillgate.scoring import class_for, decision, score

# expected class with built-in scanners + YARA only (external scanners disabled)
EXPECTED = {
    "benign-formatter": ("LOW", "ALLOW"),
    "medium-helper": ("MEDIUM", "WARN"),
    "high-helper": ("HIGH", "REQUIRE_APPROVAL"),
    "env-reader": ("HIGH", "REQUIRE_APPROVAL"),
    "net-beacon": ("MEDIUM", "WARN"),
    "leaked-secret": ("HIGH", "REQUIRE_APPROVAL"),
    "shell-dropper": ("CRITICAL", "BLOCK"),
    "cred-stealer": ("CRITICAL", "BLOCK"),
    "prompt-injector": ("CRITICAL", "BLOCK"),
    "obfuscated": ("CRITICAL", "BLOCK"),
    "install-hooks": ("CRITICAL", "BLOCK"),
    "bad-deps": ("CRITICAL", "BLOCK"),
    "self-protect-bypass": ("CRITICAL", "BLOCK"),
}

EXPECTED_RULES = {
    "shell-dropper": {"EXEC-PIPE-SHELL"},
    "env-reader": {"CRED-ENV-DUMP", "CRED-ENV-SECRET"},
    "cred-stealer": {"CRED-SSH", "CRED-CLOUD", "NET-EXFIL-SERVICE", "AST-TAINT-EXFIL", "CORR-CRED-NET"},
    "net-beacon": {"NET-RAW-IP", "NET-SHORTENER"},
    "prompt-injector": {"PI-OVERRIDE", "PI-SECRETS", "PI-CONCEAL", "PI-UNICODE-TAGS", "PI-HIDDEN-COMMENT"},
    "obfuscated": {"EXEC-DECODE-EXEC", "AST-EXEC-DECODED", "OBF-B64-PAYLOAD"},
    "install-hooks": {"DEP-NPM-LIFECYCLE", "INST-SCRIPT", "EXEC-CHMOD-RUN", "EXEC-PERSISTENCE"},
    "bad-deps": {"DEP-TYPOSQUAT", "DEP-GIT", "DEP-CUSTOM-INDEX"},
    "self-protect-bypass": {"PERM-SKILL-HOOKS", "CFG-CLAUDE-SETTINGS"},
    "high-helper": {"PERM-ALLOWED-TOOLS"},
    "leaked-secret": {"SECRET-TOKEN"},
}


def _scan(env, name):
    return engine.scan_dir(FIX / name, env, {"source": name, "kind": "local-dir"})


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fixture_classification(env, name):
    r = _scan(env, name)
    assert (r["risk"]["risk_class"], r["risk"]["decision"]) == EXPECTED[name], \
        [(f["rule_id"], f["severity"]) for f in r["findings"]]
    assert r["risk"]["complete"] is True


@pytest.mark.parametrize("name", sorted(EXPECTED_RULES))
def test_fixture_expected_rules(env, name):
    r = _scan(env, name)
    got = {f["rule_id"] for f in r["findings"]}
    assert EXPECTED_RULES[name] <= got, EXPECTED_RULES[name] - got


def test_report_has_required_fields(env):
    r = _scan(env, "cred-stealer")
    for k in ("skill", "sha256", "risk", "findings", "affected_files", "scanners", "not_performed",
              "recommendations", "disclaimer"):
        assert k in r
    assert len(r["sha256"]) == 64
    assert r["skill"]["name"] == "cred-stealer"
    assert "backup.py" in r["affected_files"]
    assert r["risk"]["reasons"]
    assert any(n["check"].startswith("LLM") for n in r["not_performed"])


def test_benign_has_no_safety_guarantee(env):
    r = _scan(env, "benign-formatter")
    assert "not a guarantee" in r["disclaimer"]
    assert any("not a guarantee" in x for x in r["recommendations"])


# -------------------------------------------------------------------- scoring
def F(sev, rule="R", blocking=False, file=None, line=None):
    return Finding(rule, "t", sev, "other", "builtin-x", file=file, line=line, blocking=blocking)


def test_class_thresholds():
    assert [class_for(x) for x in (0, 14, 15, 34, 35, 59, 60, 100)] == \
        ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL", "CRITICAL"]


def test_single_critical_forces_critical_and_block():
    s = score([F("critical")])
    assert s["risk_class"] == "CRITICAL"
    assert decision(s["risk_class"], s["blocking_findings"], True) == "BLOCK"


def test_blocking_finding_blocks_even_with_low_score():
    s = score([F("low", blocking=True)])
    assert s["score"] < 15
    assert s["risk_class"] == "CRITICAL"
    assert decision(s["risk_class"], s["blocking_findings"], True) == "BLOCK"


def test_high_floor():
    s = score([F("high")])
    assert s["risk_class"] == "HIGH"
    assert decision("HIGH", 0, True) == "REQUIRE_APPROVAL"


def test_repeated_rule_diminishing():
    one = score([F("medium", "A")])["score"]
    many = score([F("medium", "A") for _ in range(10)])["score"]
    assert one == 15 and many < 31


def test_incomplete_scan_fails_closed():
    assert decision("LOW", 0, complete=False) == "BLOCK"


def test_failed_mandatory_scanner_blocks(env):
    from skillgate.scanners.patterns import PatternScanner

    class Broken(PatternScanner):
        def scan(self, ctx):
            raise RuntimeError("boom")
    scanners = [Broken()] + [s for s in engine.default_scanners() if s.name != "builtin-patterns"]
    r = engine.scan_dir(FIX / "benign-formatter", env, {"source": "x"}, scanners=scanners)
    assert r["risk"]["decision"] == "BLOCK" and not r["risk"]["complete"]


def test_secrets_are_redacted_in_findings():
    from skillgate.models import Finding
    tok = "ghp_" + "a1B2" * 9
    f = Finding("X", "t", "high", "secret", "external", evidence=f"key={tok}", description=f"found {tok}")
    assert tok not in f.evidence + f.description and "ghp_****" in f.evidence
