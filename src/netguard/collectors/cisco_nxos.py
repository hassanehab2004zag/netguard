"""Cisco NX-OS collector."""

from __future__ import annotations

from ..models import Credentials, Device, Vendor
from . import _netmiko
from .base import BaseCollector


class CiscoNXOSCollector(BaseCollector):
    """Collects the running config from Cisco NX-OS devices."""

    vendor = Vendor.CISCO_NXOS

    def collect(self, device: Device, creds: Credentials) -> str:
        return _netmiko.fetch(device, creds)
