"""Collector contracts and error types."""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..models import Credentials, Device, Vendor


class CollectorError(Exception):
    """Base class for collection failures."""


class AuthError(CollectorError):
    """Authentication failed."""


class DeviceUnreachable(CollectorError):
    """The device could not be reached at all."""


class CollectTimeout(CollectorError):
    """Connection or command timed out."""


class BaseCollector(ABC):
    """Pulls the running configuration from one vendor's devices."""

    vendor: Vendor

    @abstractmethod
    def collect(self, device: Device, creds: Credentials) -> str:
        """Return the running config as text, or raise a CollectorError."""
