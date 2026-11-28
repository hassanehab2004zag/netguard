"""Auto-remediation: dry-run, apply + verify, rollback, audit trail."""

import pytest
from typer.testing import CliRunner

from netguard.cli import app
from netguard.collectors.base import DeviceUnreachable
from netguard.compliance.models import FixBlock, Rule
from netguard.models import Device, Vendor
from netguard.remediation import FixStatus, apply_fix, read_log

runner = CliRunner()


def _rule(risk: str = "safe") -> Rule:
    return Rule(
        id="t-banner",
        title="banner set",
        severity="medium",
        vendor="cisco_ios",
        match_type="regex_present",
        pattern="^banner motd ",
        remediation="set a banner",
        fix=FixBlock(
            commands=["banner motd !nope!"],
            risk=risk,
            rollback=["no banner motd"],
        ),
    )


def _device() -> Device:
    return Device(name="r1", host="192.0.2.1", vendor=Vendor.CISCO_IOS)


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("NETGUARD_USERNAME", "u")
    monkeypatch.setenv("NETGUARD_PASSWORD", "p")


class FakeDevice:
    """Scripted device: collect() pops configs, push() records commands."""

    def __init__(self, *configs: str) -> None:
        self.configs = list(configs)
        self.pushed: list[list[str]] = []

    def collect(self, device, creds) -> str:
        if not self.configs:
            raise DeviceUnreachable("gone")
        return self.configs.pop(0)

    def push(self, device, creds, commands: list[str]) -> str:
        self.pushed.append(commands)
        return "ok"


def test_dry_run_pushes_nothing(tmp_path) -> None:
    fake = FakeDevice()
    outcome = apply_fix(_device(), _rule(), data_dir=tmp_path, who="hassan",
                        dry_run=True, collect_fn=fake.collect, push_fn=fake.push)
    assert outcome.status is FixStatus.DRY_RUN
    assert fake.pushed == []
    (entry,) = read_log(tmp_path)
    assert entry["action"] == "dry_run" and entry["who"] == "hassan"


def test_apply_verified(tmp_path) -> None:
    fake = FakeDevice("hostname r1\n", "hostname r1\nbanner motd !nope!\n")
    outcome = apply_fix(_device(), _rule(), data_dir=tmp_path, who="hassan",
                        dry_run=False, collect_fn=fake.collect, push_fn=fake.push)
    assert outcome.status is FixStatus.APPLIED
    assert fake.pushed == [["banner motd !nope!"]]
    statuses = [e["status"] for e in read_log(tmp_path)]
    assert statuses == ["applied"]


def test_apply_rolls_back_when_rule_still_fails(tmp_path) -> None:
    fake = FakeDevice("hostname r1\n", "hostname r1\n", "hostname r1\n")
    outcome = apply_fix(_device(), _rule(), data_dir=tmp_path, who="hassan",
                        dry_run=False, collect_fn=fake.collect, push_fn=fake.push)
    assert outcome.status is FixStatus.ROLLED_BACK
    assert fake.pushed == [["banner motd !nope!"], ["no banner motd"]]


def test_apply_rolls_back_when_device_drops(tmp_path) -> None:
    fake = FakeDevice("hostname r1\n")  # second collect raises
    outcome = apply_fix(_device(), _rule(), data_dir=tmp_path, who="hassan",
                        dry_run=False, collect_fn=fake.collect, push_fn=fake.push)
    assert outcome.status is FixStatus.ROLLED_BACK
    assert ["no banner motd"] in fake.pushed


def test_cli_fix_dry_run_default(monkeypatch, tmp_path, sample_config) -> None:
    inv = tmp_path / "devices.yaml"
    inv.write_text(
        "devices:\n  - name: r1\n    host: 192.0.2.1\n    vendor: cisco_ios\n",
        encoding="utf-8",
    )
    from netguard.collectors import _netmiko

    monkeypatch.setattr(_netmiko, "fetch", lambda d, c: sample_config)
    data = tmp_path / "data"
    runner.invoke(app, ["backup", "-i", str(inv), "--data-dir", str(data)])
    result = runner.invoke(
        app,
        ["fix", "r1", "-i", str(inv), "--data-dir", str(data),
         "--rule", "ios-banner-configured"],
    )
    assert result.exit_code == 0
    assert "[dry_run] ios-banner-configured" in result.output


def test_cli_risky_needs_force(monkeypatch, tmp_path, sample_config) -> None:
    inv = tmp_path / "devices.yaml"
    inv.write_text(
        "devices:\n  - name: r1\n    host: 192.0.2.1\n    vendor: cisco_ios\n",
        encoding="utf-8",
    )
    from netguard.collectors import _netmiko

    monkeypatch.setattr(_netmiko, "fetch", lambda d, c: sample_config)
    data = tmp_path / "data"
    runner.invoke(app, ["backup", "-i", str(inv), "--data-dir", str(data)])
    result = runner.invoke(
        app, ["fix", "r1", "--apply", "-i", str(inv), "--data-dir", str(data),
              "--rule", "ios-no-default-snmp-community"]
    )
    assert result.exit_code == 0
    assert "risky, needs --force" in result.output
