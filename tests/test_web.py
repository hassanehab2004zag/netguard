"""Dashboard: auth, pages, and REST API via FastAPI TestClient."""

import pytest
from fastapi.testclient import TestClient

from netguard.git_store import GitStore
from netguard.web.app import create_app

AUTH = ("admin", "netguard")


@pytest.fixture()
def client(tmp_path):
    inv = tmp_path / "devices.yaml"
    inv.write_text(
        "devices:\n  - name: r1\n    host: 192.0.2.1\n    vendor: cisco_ios\n",
        encoding="utf-8",
    )
    GitStore(tmp_path).save("r1", "hostname r1\n")
    app = create_app(tmp_path, inv, "rules")
    return TestClient(app)


def test_auth_required(client) -> None:
    assert client.get("/").status_code == 401
    assert client.get("/api/devices").status_code == 401
    assert client.post("/api/audit/run").status_code == 401


def test_overview_empty_then_after_audit(client) -> None:
    assert "No audits yet" in client.get("/", auth=AUTH).text
    response = client.post("/api/audit/run", auth=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert 0.0 <= body["overall_score"] < 100.0
    overview = client.get("/", auth=AUTH).text
    assert "r1" in overview


def test_api_endpoints(client) -> None:
    client.post("/api/audit/run", auth=AUTH)
    devices = client.get("/api/devices", auth=AUTH).json()
    assert devices[0]["device"] == "r1"
    assert devices[0]["failed"]  # the stored config fails some rules
    latest = client.get("/api/audits/latest", auth=AUTH).json()
    assert latest["run"]["id"] >= 1
    history = client.get("/api/devices/r1/history", auth=AUTH).json()
    assert history and history[0]["score"] == devices[0]["score"]


def test_device_and_drift_pages(client) -> None:
    client.post("/api/audit/run", auth=AUTH)
    assert "r1" in client.get("/devices/r1", auth=AUTH).text
    drift = client.get("/drift", auth=AUTH)
    assert drift.status_code == 200
    assert "r1" in drift.text  # git history shows the device
