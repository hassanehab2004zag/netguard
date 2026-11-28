"""Load and validate the device inventory (devices.yaml)."""

from __future__ import annotations

from pathlib import Path

import yaml

from .models import Device


class InventoryError(Exception):
    """Raised for unreadable or invalid inventory files."""


def load_inventory(path: str | Path) -> list[Device]:
    """Parse devices.yaml into validated Device models."""
    inventory_path = Path(path)
    if not inventory_path.is_file():
        raise InventoryError(f"inventory file not found: {inventory_path}")
    raw = yaml.safe_load(inventory_path.read_text(encoding="utf-8")) or {}
    entries = raw.get("devices")
    if not isinstance(entries, list) or not entries:
        raise InventoryError("inventory must contain a non-empty 'devices' list")
    devices = [Device.model_validate(entry) for entry in entries]
    names = [d.name for d in devices]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        raise InventoryError(f"duplicate device names: {', '.join(duplicates)}")
    return devices


def find_device(devices: list[Device], name: str) -> Device:
    """Return one device by name or raise InventoryError."""
    for device in devices:
        if device.name == name:
            return device
    known = ", ".join(d.name for d in devices)
    raise InventoryError(f"unknown device '{name}'. Known: {known}")
