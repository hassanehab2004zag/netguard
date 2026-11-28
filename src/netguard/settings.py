"""Environment and .env handling. No secret ever lives in code or inventory."""

from __future__ import annotations

import os
from pathlib import Path

from .models import Credentials, Device


class CredentialError(Exception):
    """Raised when the env vars a device needs are missing."""


def load_dotenv(path: str | Path = ".env") -> int:
    """Minimal .env loader (KEY=VALUE, # comments, optional quotes).

    Variables already present in the environment win. Returns how many were loaded.
    """
    env_path = Path(path)
    if not env_path.is_file():
        return 0
    loaded = 0
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value
            loaded += 1
    return loaded


def resolve_credentials(device: Device) -> Credentials:
    """Read the device's credentials from the env vars named in the inventory."""
    missing = []
    username = os.getenv(device.username_env)
    password = os.getenv(device.password_env)
    if not username:
        missing.append(device.username_env)
    if not password:
        missing.append(device.password_env)
    if missing:
        raise CredentialError(f"{device.name}: missing env vars: {', '.join(missing)}")
    enable = os.getenv(device.enable_env) if device.enable_env else None
    return Credentials(username=username or "", password=password or "", enable=enable)
