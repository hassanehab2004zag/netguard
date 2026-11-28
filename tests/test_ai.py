"""AI explainer: privacy, caching, graceful degradation. API fully mocked."""

import json

import pytest

from netguard.ai import explainer
from netguard.ai.explainer import AIError, explain
from netguard.compliance.engine import audit_device, load_rules
from netguard.models import Device, Vendor

GOOD_JSON = json.dumps(
    {
        "devices": [
            {
                "device": "device-1",
                "issues": [
                    {
                        "rule_id": "ios-no-default-snmp-community",
                        "explanation": "default SNMP community",
                        "real_world_risk": "anyone can read device data",
                        "priority": 1,
                    }
                ],
            }
        ],
        "executive_summary": "Posture is weak; fix SNMP first.",
    }
)


def _reports(sample_config):
    device = Device(name="core-rtr-01", host="10.0.0.1", vendor=Vendor.CISCO_IOS)
    return [audit_device(device, sample_config, load_rules("rules"))]


def test_skips_without_api_key(monkeypatch, tmp_path, sample_config) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert explain(_reports(sample_config), cache_dir=tmp_path) is None


def test_anonymizes_and_calls_api(monkeypatch, tmp_path, sample_config) -> None:
    captured = {}

    def fake_call(prompt: str, api_key: str, model: str) -> str:
        captured["prompt"] = prompt
        return GOOD_JSON

    monkeypatch.setattr(explainer, "_call_claude", fake_call)
    report = explain(_reports(sample_config), api_key="k", cache_dir=tmp_path)
    assert report is not None
    # real device name never leaves the machine
    assert "core-rtr-01" not in captured["prompt"]
    assert "device-1" in captured["prompt"]
    # but the local report shows the real name again
    assert report.devices[0].device == "core-rtr-01"
    assert "SNMP" in report.executive_summary


def test_cache_avoids_second_call(monkeypatch, tmp_path, sample_config) -> None:
    calls = []

    def fake_call(prompt: str, api_key: str, model: str) -> str:
        calls.append(1)
        return GOOD_JSON

    monkeypatch.setattr(explainer, "_call_claude", fake_call)
    explain(_reports(sample_config), api_key="k", cache_dir=tmp_path)
    explain(_reports(sample_config), api_key="k", cache_dir=tmp_path)
    assert len(calls) == 1


def test_invalid_json_raises(monkeypatch, tmp_path, sample_config) -> None:
    monkeypatch.setattr(explainer, "_call_claude", lambda p, k, m: "not json at all")
    with pytest.raises(AIError):
        explain(_reports(sample_config), api_key="k", cache_dir=tmp_path)
