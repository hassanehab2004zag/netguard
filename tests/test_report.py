"""HTML report rendering."""

from netguard.compliance.engine import audit_device, load_rules
from netguard.models import Device, Vendor
from netguard.reporting.report import render_html


def _reports(sample_config: str):
    device = Device(name="core-rtr-01", host="192.0.2.1", vendor=Vendor.CISCO_IOS)
    report = audit_device(device, sample_config, load_rules("rules"))
    return [report], report.score


def test_report_contains_scores_and_remediation(sample_config) -> None:
    reports, score = _reports(sample_config)
    html = render_html(reports, score)
    assert "NetGuard Compliance Report" in html
    assert "core-rtr-01" in html
    assert f"{score}%" in html
    assert "critical" in html  # severity grouping
    assert "SNMPv3" in html  # remediation text


def test_report_escapes_html(sample_config) -> None:
    reports, score = _reports(sample_config)
    evil = reports[0].results[0].model_copy(
        update={"title": "<script>alert(1)</script>", "passed": False}
    )
    reports[0].results.append(evil)
    html = render_html(reports, score)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_perfect_score_shows_ok() -> None:
    device = Device(name="mt1", host="192.0.2.2", vendor=Vendor.MIKROTIK)
    config = "/ip service set telnet disabled=yes\n/ip service set ftp disabled=yes\n"
    from netguard.compliance.models import Rule

    rules = [
        Rule(
            id="r", title="telnet off", severity="high", vendor="mikrotik",
            match_type="regex_absent", pattern="set telnet disabled=no",
            remediation="disable telnet",
        )
    ]
    from netguard.compliance.engine import audit_device as audit

    report = audit(device, config, rules)
    html = render_html([report], report.score)
    assert report.score == 100.0
    assert "All checks passed." in html


def test_ai_insights_render(sample_config) -> None:
    from netguard.ai.explainer import (
        DeviceExplanation,
        ExplanationReport,
        IssueExplanation,
    )

    reports, score = _reports(sample_config)
    insights = ExplanationReport(
        devices=[
            DeviceExplanation(
                device="core-rtr-01",
                issues=[
                    IssueExplanation(
                        rule_id="x", explanation="why", real_world_risk="bad", priority=1
                    )
                ],
            )
        ],
        executive_summary="summary line",
    )
    html = render_html(reports, score, insights)
    assert "AI Insights" in html
    assert "summary line" in html
