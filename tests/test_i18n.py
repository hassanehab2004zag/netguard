"""Arabic translation: rules carry it, report toggles it, dashboard serves RTL."""

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from netguard.compliance.engine import audit_device, load_rules
from netguard.git_store import GitStore
from netguard.models import Device, Vendor
from netguard.reporting.report import render_html
from netguard.web.app import create_app

runner = CliRunner()
AUTH = ("admin", "netguard")


def test_rules_carry_arabic(sample_config) -> None:
    device = Device(name="r1", host="192.0.2.1", vendor=Vendor.CISCO_IOS)
    report = audit_device(device, sample_config, load_rules("rules"))
    failed = {r.rule_id: r for r in report.failed}
    assert failed["ios-no-default-snmp-community"].title_ar
    assert failed["ios-no-default-snmp-community"].remediation_ar


def test_report_rtl_and_toggle(sample_config) -> None:
    device = Device(name="r1", host="192.0.2.1", vendor=Vendor.CISCO_IOS)
    report = audit_device(device, sample_config, load_rules("rules"))
    html_ar = render_html([report], report.score, lang="ar")
    assert 'dir="rtl"' in html_ar
    assert "تقرير امتثال" in html_ar
    assert "setLang" in html_ar  # the EN/AR toggle
    html_en = render_html([report], report.score, lang="en")
    assert 'dir="ltr"' in html_en


def test_dashboard_arabic(tmp_path) -> None:
    inv = tmp_path / "devices.yaml"
    inv.write_text(
        "devices:\n  - name: r1\n    host: 192.0.2.1\n    vendor: cisco_ios\n",
        encoding="utf-8",
    )
    GitStore(tmp_path).save("r1", "hostname r1\n")
    client = TestClient(create_app(tmp_path, inv, "rules"))
    client.post("/api/audit/run", auth=AUTH)
    overview = client.get("/?lang=ar", auth=AUTH)
    assert overview.status_code == 200
    assert 'dir="rtl"' in overview.text
    assert "نظرة عامة" in overview.text
    device = client.get("/devices/r1?lang=ar", auth=AUTH)
    assert 'dir="rtl"' in device.text
    assert "تاريخ النتيجة" in device.text
    drift = client.get("/drift?lang=ar", auth=AUTH)
    assert "سجل التغييرات" in drift.text
    # API exposes both languages for the client-side picker
    latest = client.get("/api/audits/latest", auth=AUTH).json()
    rule = latest["devices"][0]["failed"][0]
    assert "title_ar" in rule and "remediation_ar" in rule
