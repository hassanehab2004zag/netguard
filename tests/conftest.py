"""Shared fixtures for the NetGuard test suite."""

from __future__ import annotations

from pathlib import Path

import pytest

from netguard.models import Device, Vendor

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture()
def sample_config() -> str:
    """Cisco IOS config containing several kinds of secrets."""
    return (FIXTURES / "cisco_ios_sample.cfg").read_text(encoding="utf-8")


@pytest.fixture()
def device() -> Device:
    return Device(name="core-rtr-01", host="192.0.2.1", vendor=Vendor.CISCO_IOS)
