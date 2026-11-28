"""netguard audit over stored configs."""

import json

from typer.testing import CliRunner

from netguard.cli import app
from netguard.collectors import _netmiko

runner = CliRunner()

INVENTORY = (
    "devices:\n"
    "  - name: r1\n    host: 192.0.2.1\n    vendor: cisco_ios\n"
    "  - name: ghost\n    host: 192.0.2.99\n    vendor: mikrotik\n"
)


def test_audit_json(monkeypatch, tmp_path, sample_config) -> None:
    inv = tmp_path / "devices.yaml"
    inv.write_text(INVENTORY, encoding="utf-8")
    data = tmp_path / "data"
    monkeypatch.setattr(
        _netmiko, "fetch",
        lambda device, creds: sample_config if device.name == "r1" else "/export\n",
    )
    monkeypatch.setenv("NETGUARD_USERNAME", "admin")
    monkeypatch.setenv("NETGUARD_PASSWORD", "pw")
    # only back up r1, so ghost has no stored config
    runner.invoke(
        app, ["backup", "-i", str(inv), "--data-dir", str(data), "--device", "r1"]
    )
    result = runner.invoke(
        app, ["audit", "-i", str(inv), "--data-dir", str(data), "--format", "json"]
    )
    assert result.exit_code == 1  # r1 has failing rules
    assert "[skip] ghost" in result.output
    skip_line = "[skip] ghost: no stored config (run backup first)\n"
    payload = json.loads(result.output.split(skip_line)[-1])
    assert 0.0 <= payload["overall_score"] < 100.0
    (r1,) = payload["devices"]
    assert r1["device"] == "r1"
    assert any(not r["passed"] for r in r1["results"])


def test_audit_bad_format(monkeypatch, tmp_path, sample_config) -> None:
    inv = tmp_path / "devices.yaml"
    inv.write_text(INVENTORY, encoding="utf-8")
    result = runner.invoke(
        app, ["audit", "-i", str(inv), "--data-dir", str(tmp_path / "d"), "-f", "xml"]
    )
    assert result.exit_code == 2
