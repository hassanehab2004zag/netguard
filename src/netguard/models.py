"""Pydantic models for devices, credentials, and collection results."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class Vendor(StrEnum):
    """Supported network device vendors."""

    CISCO_IOS = "cisco_ios"
    CISCO_NXOS = "cisco_nxos"
    MIKROTIK = "mikrotik"
    JUNIPER = "juniper"
    FORTINET = "fortinet"


class Device(BaseModel):
    """A managed device. Secrets are referenced by env-var name only."""

    name: str
    host: str
    vendor: Vendor
    port: int = 22
    username_env: str = "NETGUARD_USERNAME"
    password_env: str = "NETGUARD_PASSWORD"
    enable_env: str | None = None
    group: str | None = None
    tags: list[str] = Field(default_factory=list)


class Credentials(BaseModel):
    """Resolved credentials for one collection run. Never written to disk."""

    username: str
    password: str
    enable: str | None = None


class CollectStatus(StrEnum):
    """Outcome of a collection attempt."""

    OK = "ok"
    AUTH_FAILED = "auth_failed"
    UNREACHABLE = "unreachable"
    TIMEOUT = "timeout"
    ERROR = "error"


class CollectResult(BaseModel):
    """What happened when we tried to pull one device's config."""

    device: str
    status: CollectStatus
    config: str | None = None
    error: str | None = None
    duration_s: float = 0.0
