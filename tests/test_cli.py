"""End-to-end CLI tests with a mocked driver and temp storage."""

from typer.testing import CliRunner

from netguard.cli import app
from netguard.collectors import _netmiko
from netguard.collectors.base import AuthError

runner = CliRunner()

INVENTORY = (
    "devices:\n"
    "  - name: r1\n    host: 192.0.2.1\n    vendor: cisco_ios\n"
)


def _setup(monkeypatch, tmp_path, sample_config):
    inv = tmp_path / "devices.yaml"
    inv.write_text(INVENTORY, encoding="utf-8")
    data = tmp_path / "data"
    monkeypatch.setattr(_netmiko, "fetch", lambda device, creds: sample_config)
    monkeypatch.setenv("NETGUARD_USERNAME", "admin")
    monkeypatch.setenv("NETGUARD_PASSWORD", "pw")
    return inv, data


def test_backup_commits_then_unchanged(monkeypatch, tmp_path, sample_config) -> None:
    inv, data = _setup(monkeypatch, tmp_path, sample_config)
    args = ["backup", "-i", str(inv), "--data-dir", str(data)]
    first = runner.invoke(app, args)
    assert first.exit_code == 0, first.output
    assert "[ok] r1: committed" in first.output
    stored = (data / "configs" / "r1.cfg").read_text(encoding="utf-8")
    assert "$1$mERr" not in stored  # secrets masked before storage
    second = runner.invoke(app, args)
    assert second.exit_code == 0
    assert "[ok] r1: unchanged" in second.output


def test_backup_failure_exit_code(monkeypatch, tmp_path) -> None:
    inv = tmp_path / "devices.yaml"
    inv.write_text(INVENTORY, encoding="utf-8")
    monkeypatch.setattr(
        _netmiko, "fetch",
        lambda device, creds: (_ for _ in ()).throw(AuthError("denied")),
    )
    monkeypatch.setenv("NETGUARD_USERNAME", "admin")
    monkeypatch.setenv("NETGUARD_PASSWORD", "pw")
    result = runner.invoke(app, ["backup", "-i", str(inv), "--data-dir", str(tmp_path / "d")])
    assert result.exit_code == 1
    assert "[auth_failed] r1" in result.output


def test_diff_command(monkeypatch, tmp_path, sample_config) -> None:
    inv, data = _setup(monkeypatch, tmp_path, sample_config)
    runner.invoke(app, ["backup", "-i", str(inv), "--data-dir", str(data)])
    changed = sample_config.replace("hostname core-rtr-01", "hostname core-rtr-02")
    monkeypatch.setattr(_netmiko, "fetch", lambda device, creds: changed)
    runner.invoke(app, ["backup", "-i", str(inv), "--data-dir", str(data)])
    result = runner.invoke(app, ["diff", "r1", "--data-dir", str(data)])
    assert result.exit_code == 0
    assert "-hostname core-rtr-01" in result.output
    assert "+hostname core-rtr-02" in result.output
