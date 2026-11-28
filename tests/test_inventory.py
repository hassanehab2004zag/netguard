"""Inventory loading and validation."""

import pytest

from netguard.inventory import InventoryError, find_device, load_inventory
from netguard.models import Vendor


def _write(tmp_path, body: str):
    path = tmp_path / "devices.yaml"
    path.write_text(body, encoding="utf-8")
    return path


def test_load_valid_inventory(tmp_path) -> None:
    path = _write(
        tmp_path,
        "devices:\n"
        "  - name: r1\n    host: 192.0.2.1\n    vendor: cisco_ios\n"
        "  - name: mt1\n    host: 192.0.2.2\n    vendor: mikrotik\n"
        "    username_env: MT_USER\n    password_env: MT_PASS\n",
    )
    devices = load_inventory(path)
    assert [d.name for d in devices] == ["r1", "mt1"]
    assert devices[0].vendor is Vendor.CISCO_IOS
    assert devices[1].username_env == "MT_USER"
    assert devices[0].port == 22


def test_missing_file(tmp_path) -> None:
    with pytest.raises(InventoryError, match="not found"):
        load_inventory(tmp_path / "nope.yaml")


def test_duplicate_names_rejected(tmp_path) -> None:
    path = _write(
        tmp_path,
        "devices:\n"
        "  - name: r1\n    host: 192.0.2.1\n    vendor: cisco_ios\n"
        "  - name: r1\n    host: 192.0.2.3\n    vendor: juniper\n",
    )
    with pytest.raises(InventoryError, match="duplicate"):
        load_inventory(path)


def test_find_device(tmp_path) -> None:
    path = _write(tmp_path, "devices:\n  - name: r1\n    host: 192.0.2.1\n    vendor: cisco_ios\n")
    devices = load_inventory(path)
    assert find_device(devices, "r1").host == "192.0.2.1"
    with pytest.raises(InventoryError, match="unknown device"):
        find_device(devices, "ghost")
