"""Collector registry: one collector per supported vendor."""

from ..models import Vendor
from .base import (
    AuthError,
    BaseCollector,
    CollectorError,
    CollectTimeout,
    DeviceUnreachable,
)
from .cisco_ios import CiscoIOSCollector
from .cisco_nxos import CiscoNXOSCollector
from .fortinet import FortinetCollector
from .juniper import JuniperCollector
from .mikrotik import MikroTikCollector

REGISTRY: dict[Vendor, type[BaseCollector]] = {
    Vendor.CISCO_IOS: CiscoIOSCollector,
    Vendor.CISCO_NXOS: CiscoNXOSCollector,
    Vendor.MIKROTIK: MikroTikCollector,
    Vendor.JUNIPER: JuniperCollector,
    Vendor.FORTINET: FortinetCollector,
}

__all__ = [
    "AuthError",
    "BaseCollector",
    "CollectorError",
    "CollectTimeout",
    "DeviceUnreachable",
    "REGISTRY",
    "get_collector",
]


def get_collector(vendor: Vendor) -> BaseCollector:
    """Instantiate the collector for a vendor."""
    try:
        return REGISTRY[vendor]()
    except KeyError as exc:
        raise CollectorError(f"no collector registered for vendor {vendor}") from exc
