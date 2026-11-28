"""Shared Netmiko driver, imported lazily so tests need no SSH stack."""

from __future__ import annotations

from ..models import Credentials, Device, Vendor
from .base import AuthError, CollectorError, CollectTimeout, DeviceUnreachable

# vendor -> (netmiko device_type, command that prints the running config)
DRIVER_MAP: dict[Vendor, tuple[str, str]] = {
    Vendor.CISCO_IOS: ("cisco_ios", "show running-config"),
    Vendor.CISCO_NXOS: ("cisco_nxos", "show running-config"),
    Vendor.MIKROTIK: ("mikrotik_routeros", "/export"),
    Vendor.JUNIPER: ("juniper_junos", "show configuration"),
    Vendor.FORTINET: ("fortinet", "show full-configuration"),
}

CONNECT_TIMEOUT_S = 15
COMMAND_TIMEOUT_S = 45


def fetch(device: Device, creds: Credentials) -> str:
    """Fetch the running config via Netmiko, mapping driver errors to ours."""
    try:
        from netmiko import ConnectHandler
        from netmiko.exceptions import (
            NetmikoAuthenticationException,
            NetmikoTimeoutException,
        )
    except ImportError as exc:  # pragma: no cover - netmiko is a hard dependency
        raise CollectorError("netmiko is not installed") from exc

    device_type, command = DRIVER_MAP[device.vendor]
    params = {
        "device_type": device_type,
        "host": device.host,
        "port": device.port,
        "username": creds.username,
        "password": creds.password,
        "secret": creds.enable or "",
        "timeout": CONNECT_TIMEOUT_S,
        "conn_timeout": CONNECT_TIMEOUT_S,
        "auth_timeout": CONNECT_TIMEOUT_S + 5,
        "banner_timeout": CONNECT_TIMEOUT_S,
        "fast_cli": False,
    }
    try:
        with ConnectHandler(**params) as conn:
            if creds.enable:
                conn.enable()
            return str(conn.send_command(command, read_timeout=COMMAND_TIMEOUT_S))
    except NetmikoAuthenticationException as exc:
        raise AuthError(f"{device.name}: authentication failed") from exc
    except NetmikoTimeoutException as exc:
        raise CollectTimeout(f"{device.name}: connection timed out") from exc
    except OSError as exc:
        raise DeviceUnreachable(f"{device.name}: {exc}") from exc
    except Exception as exc:  # driver-specific failures we did not map
        raise CollectorError(f"{device.name}: {exc}") from exc
