"""Collector behavior with a mocked Netmiko driver."""

import pytest

from netguard.collectors import _netmiko, get_collector
from netguard.collectors.base import AuthError, CollectTimeout
from netguard.collectors.parallel import collect_all
from netguard.models import CollectStatus, Credentials, Device, Vendor
from netguard.settings import CredentialError, resolve_credentials

CREDS = Credentials(username="u", password="p")


def _fake_fetch(text):
    def fetch(device: Device, creds: Credentials) -> str:
        return text
    return fetch


def test_successful_collect(monkeypatch, device, sample_config) -> None:
    monkeypatch.setattr(_netmiko, "fetch", _fake_fetch(sample_config))
    assert get_collector(device.vendor).collect(device, CREDS) == sample_config


def test_collect_all_ok(monkeypatch, device, sample_config) -> None:
    monkeypatch.setattr(_netmiko, "fetch", _fake_fetch(sample_config))
    devices = [
        device,
        Device(name="nx1", host="192.0.2.3", vendor=Vendor.CISCO_NXOS),
        Device(name="mt1", host="192.0.2.4", vendor=Vendor.MIKROTIK),
    ]
    results = collect_all(devices, lambda d: CREDS, workers=3)
    assert [r.device for r in results] == ["core-rtr-01", "mt1", "nx1"]
    assert all(r.status is CollectStatus.OK for r in results)


def test_auth_failure_mapped(monkeypatch, device) -> None:
    def fail(device: Device, creds: Credentials) -> str:
        raise AuthError("bad password")
    monkeypatch.setattr(_netmiko, "fetch", fail)
    (result,) = collect_all([device], lambda d: CREDS)
    assert result.status is CollectStatus.AUTH_FAILED
    assert "bad password" in (result.error or "")


def test_timeout_mapped(monkeypatch, device) -> None:
    def slow(device: Device, creds: Credentials) -> str:
        raise CollectTimeout("too slow")
    monkeypatch.setattr(_netmiko, "fetch", slow)
    (result,) = collect_all([device], lambda d: CREDS)
    assert result.status is CollectStatus.TIMEOUT


def test_missing_credentials_reported(monkeypatch, device) -> None:
    monkeypatch.delenv("NETGUARD_USERNAME", raising=False)
    monkeypatch.delenv("NETGUARD_PASSWORD", raising=False)
    (result,) = collect_all([device], resolve_credentials)
    assert result.status is CollectStatus.ERROR
    assert "missing env vars" in (result.error or "")


def test_resolve_credentials_reads_named_env(monkeypatch) -> None:
    monkeypatch.setenv("R1_USER", "admin")
    monkeypatch.setenv("R1_PASS", "s3cret")
    device = Device(
        name="r1", host="192.0.2.9", vendor=Vendor.JUNIPER,
        username_env="R1_USER", password_env="R1_PASS",
    )
    creds = resolve_credentials(device)
    assert creds.username == "admin" and creds.password == "s3cret"
    with pytest.raises(CredentialError):
        resolve_credentials(Device(name="r2", host="192.0.2.10", vendor=Vendor.FORTINET,
                                   username_env="NOPE_U", password_env="NOPE_P"))
