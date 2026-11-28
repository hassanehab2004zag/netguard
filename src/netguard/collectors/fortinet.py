"""Fortinet FortiGate collector."""

from __future__ import annotations

from ..models import Credentials, Device, Vendor
from . import _netmiko
from .base import BaseCollector


class FortinetCollector(BaseCollector):
    """Collects the running config from Fortinet FortiGate devices."""

    vendor = Vendor.FORTINET

    def collect(self, device: Device, creds: Credentials) -> str:
        return _netmiko.fetch(device, creds)
