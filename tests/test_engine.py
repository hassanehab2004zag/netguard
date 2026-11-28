"""Rules engine: loading, evaluation semantics, and scoring."""

import pytest

from netguard.compliance.engine import (
    ComplianceError,
    audit_device,
    compute_score,
    evaluate_rule,
    load_rules,
    rules_for,
)
from netguard.compliance.models import DeviceReport, MatchType, Rule
from netguard.models import Device, Vendor

RULES_DIR = "rules"


def _rule(**kw) -> Rule:
    base = {
        "id": "t1",
        "title": "t",
        "severity": "medium",
        "vendor": "cisco_ios",
        "match_type": "regex_present",
        "pattern": "x",
        "remediation": "fix it",
    }
    return Rule(**(base | kw))


def test_load_bundled_rules() -> None:
    rules = load_rules(RULES_DIR)
    assert len(rules) >= 20
    vendors = {r.vendor for r in rules}
    assert {"cisco_ios", "cisco_nxos", "mikrotik", "juniper", "fortinet"} <= vendors


def test_duplicate_ids_rejected(tmp_path) -> None:
    body = (
        "rules:\n"
        "  - {id: a, title: t, severity: low, vendor: all,"
        " match_type: regex_present, pattern: x, remediation: r}\n"
    )
    (tmp_path / "one.yaml").write_text(body, encoding="utf-8")
    (tmp_path / "two.yaml").write_text(body, encoding="utf-8")
    with pytest.raises(ComplianceError, match="duplicate"):
        load_rules(tmp_path)


def test_missing_rules_dir() -> None:
    with pytest.raises(ComplianceError, match="not found"):
        load_rules("no/such/dir")


def test_regex_present_semantics() -> None:
    rule = _rule(pattern="^hostname \\S+")
    assert evaluate_rule(rule, "hostname r1\n").passed
    failed = evaluate_rule(rule, "no hostname here\n")
    assert not failed.passed and failed.detail == "required pattern not found"


def test_regex_absent_semantics() -> None:
    rule = _rule(match_type=MatchType.REGEX_ABSENT, pattern="telnet")
    assert evaluate_rule(rule, "transport input ssh").passed
    failed = evaluate_rule(rule, "line vty 0 4\n transport input telnet\n")
    assert not failed.passed
    assert "transport input telnet" in (failed.detail or "")


def test_contains_block_semantics() -> None:
    rule = _rule(match_type=MatchType.CONTAINS_BLOCK, pattern="ntp server 1.2.3.4\n ip ntp")
    assert evaluate_rule(rule, "ntp  server   1.2.3.4\n ip ntp\n").passed
    assert not evaluate_rule(rule, "nothing\n").passed


def test_scoring_weights() -> None:
    results = [
        evaluate_rule(_rule(id="a", severity="critical", pattern="yes"), "yes"),
        evaluate_rule(_rule(id="b", severity="low", pattern="yes"), "no"),
    ]
    # critical (5) passed, low (1) failed -> 5/6
    assert compute_score(results) == round(100 * 5 / 6, 1)
    assert compute_score([]) == 100.0


def test_rules_for_vendor_includes_all() -> None:
    rules = [_rule(id="a", vendor="cisco_ios"), _rule(id="b", vendor="all"),
             _rule(id="c", vendor="mikrotik")]
    assert [r.id for r in rules_for(rules, "cisco_ios")] == ["a", "b"]


def test_audit_device_end_to_end(sample_config) -> None:
    device = Device(name="r1", host="192.0.2.1", vendor=Vendor.CISCO_IOS)
    report = audit_device(device, sample_config, load_rules(RULES_DIR))
    assert isinstance(report, DeviceReport)
    failed_ids = {r.rule_id for r in report.failed}
    # the sample config uses the default "public" community and has no banner
    assert "ios-no-default-snmp-community" in failed_ids
    assert "ios-banner-configured" in failed_ids
    assert "ios-ntp-configured" not in failed_ids  # fixture has an ntp server
    assert 0.0 <= report.score < 100.0
