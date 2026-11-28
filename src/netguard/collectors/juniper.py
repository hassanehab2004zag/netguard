"""Juniper Junos collector."""

from __future__ import annotations

from ..models import Credentials, Device, Vendor
from . import _netmiko
from .base import BaseCollector


class JuniperCollector(BaseCollector):
    """Collects the running config from Juniper Junos devices."""

    vendor = Vendor.JUNIPER

    def collect(self, device: Device, creds: Credentials) -> str:
        return _netmiko.fetch(device, creds)
