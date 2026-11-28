"""Driver error mapping with a stubbed Netmiko."""

import netmiko
import pytest
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

from netguard.collectors import _netmiko
from netguard.collectors.base import AuthError, CollectTimeout
from netguard.models import Credentials, Device, Vendor
from netguard.remediation import push

CREDS = Credentials(username="u", password="p")
DEVICE = Device(name="r1", host="192.0.2.1", vendor=Vendor.CISCO_IOS)


class FakeConn:
    def __init__(self, **params):
        self.params = params

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return None

    def send_command(self, command, **kw):
        return f"output of {command}"

    def send_config_set(self, commands):
        return "applied"


def _raise(exc):
    def connect(**params):
        raise exc
    return connect


def test_fetch_success(monkeypatch) -> None:
    monkeypatch.setattr(netmiko, "ConnectHandler", FakeConn)
    assert _netmiko.fetch(DEVICE, CREDS) == "output of show running-config"


def test_fetch_maps_auth_error(monkeypatch) -> None:
    monkeypatch.setattr(
        netmiko, "ConnectHandler", _raise(NetmikoAuthenticationException("no"))
    )
    with pytest.raises(AuthError):
        _netmiko.fetch(DEVICE, CREDS)


def test_fetch_maps_timeout(monkeypatch) -> None:
    monkeypatch.setattr(
        netmiko, "ConnectHandler", _raise(NetmikoTimeoutException("slow"))
    )
    with pytest.raises(CollectTimeout):
        _netmiko.fetch(DEVICE, CREDS)


def test_push_success(monkeypatch) -> None:
    monkeypatch.setattr(netmiko, "ConnectHandler", FakeConn)
    assert push.push_config(DEVICE, CREDS, ["hostname x"]) == "applied"
