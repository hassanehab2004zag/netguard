"""Cisco IOS collector."""

from __future__ import annotations

from ..models import Credentials, Device, Vendor
from . import _netmiko
from .base import BaseCollector


class CiscoIOSCollector(BaseCollector):
    """Collects the running config from Cisco IOS devices."""

    vendor = Vendor.CISCO_IOS

    def collect(self, device: Device, creds: Credentials) -> str:
        return _netmiko.fetch(device, creds)
