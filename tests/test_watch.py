"""The watch loop: interval parsing and drift alerting."""

import pytest

from netguard.alerts.base import Alerter
from netguard.cli import backup_once, parse_interval, watch_cycle
from netguard.collectors import _netmiko
from netguard.models import Device, Vendor


def test_parse_interval() -> None:
    assert parse_interval("30m") == 1800
    assert parse_interval("10s") == 10
    assert parse_interval("2h") == 7200
    assert parse_interval(" 15M ") == 900
    with pytest.raises(ValueError):
        parse_interval("every now and then")


class Recorder(Alerter):
    name = "recorder"

    def __init__(self) -> None:
        self.messages: list[tuple[str, str]] = []

    def send(self, subject: str, message: str) -> None:
        self.messages.append((subject, message))


def test_watch_cycle_alerts_on_change(monkeypatch, tmp_path, sample_config) -> None:
    device = Device(name="r1", host="192.0.2.1", vendor=Vendor.CISCO_IOS)
    monkeypatch.setenv("NETGUARD_USERNAME", "u")
    monkeypatch.setenv("NETGUARD_PASSWORD", "p")
    monkeypatch.setattr(_netmiko, "fetch", lambda d, c: sample_config)
    recorder = Recorder()

    watch_cycle([device], tmp_path, 1, [recorder])
    assert len(recorder.messages) == 1  # first backup = initial commit = drift
    assert "r1" in recorder.messages[0][0]

    watch_cycle([device], tmp_path, 1, [recorder])
    assert len(recorder.messages) == 1  # unchanged: no alert

    changed = sample_config + "!\n! something new\n"
    monkeypatch.setattr(_netmiko, "fetch", lambda d, c: changed)
    watch_cycle([device], tmp_path, 1, [recorder])
    assert len(recorder.messages) == 2  # drift detected again


def test_backup_once_masks_secrets(monkeypatch, tmp_path, sample_config) -> None:
    device = Device(name="r1", host="192.0.2.1", vendor=Vendor.CISCO_IOS)
    monkeypatch.setenv("NETGUARD_USERNAME", "u")
    monkeypatch.setenv("NETGUARD_PASSWORD", "p")
    monkeypatch.setattr(_netmiko, "fetch", lambda d, c: sample_config)
    backup_once([device], tmp_path, 1)
    stored = (tmp_path / "configs" / "r1.cfg").read_text(encoding="utf-8")
    assert "cisco123" not in stored and "S3cr3tRW" not in stored
