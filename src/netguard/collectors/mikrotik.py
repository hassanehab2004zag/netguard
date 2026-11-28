"""MikroTik RouterOS collector."""

from __future__ import annotations

from ..models import Credentials, Device, Vendor
from . import _netmiko
from .base import BaseCollector


class MikroTikCollector(BaseCollector):
    """Collects the running config from MikroTik RouterOS devices."""

    vendor = Vendor.MIKROTIK

    def collect(self, device: Device, creds: Credentials) -> str:
        return _netmiko.fetch(device, creds)
