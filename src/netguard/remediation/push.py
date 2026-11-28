"""Push configuration commands to a device via Netmiko (lazy import)."""

from __future__ import annotations

from ..collectors._netmiko import DRIVER_MAP
from ..collectors.base import AuthError, CollectorError, CollectTimeout, DeviceUnreachable
from ..models import Credentials, Device


def push_config(device: Device, creds: Credentials, commands: list[str]) -> str:
    """Send configuration commands, returning the device output."""
    try:
        from netmiko import ConnectHandler
        from netmiko.exceptions import (
            NetmikoAuthenticationException,
            NetmikoTimeoutException,
        )
    except ImportError as exc:  # pragma: no cover
        raise CollectorError("netmiko is not installed") from exc

    device_type, _ = DRIVER_MAP[device.vendor]
    params = {
        "device_type": device_type,
        "host": device.host,
        "port": device.port,
        "username": creds.username,
        "password": creds.password,
        "secret": creds.enable or "",
        "timeout": 15,
        "conn_timeout": 15,
        "fast_cli": False,
    }
    try:
        with ConnectHandler(**params) as conn:
            if creds.enable:
                conn.enable()
            return str(conn.send_config_set(commands))
    except NetmikoAuthenticationException as exc:
        raise AuthError(f"{device.name}: authentication failed") from exc
    except NetmikoTimeoutException as exc:
        raise CollectTimeout(f"{device.name}: connection timed out") from exc
    except OSError as exc:
        raise DeviceUnreachable(f"{device.name}: {exc}") from exc
    except Exception as exc:
        raise CollectorError(f"{device.name}: {exc}") from exc
