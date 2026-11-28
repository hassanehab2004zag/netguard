"""Explain failed compliance rules in plain language via the Claude API.

Privacy first: only failed-rule metadata (id, title, severity, remediation)
is sent. Raw configs, IPs, hostnames, and secrets never leave the machine -
device names are anonymized to device-1, device-2, ... before the call.
Responses are cached by the hash of the failed-rules set.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import urllib.request
from pathlib import Path

from pydantic import BaseModel

from ..compliance.models import DeviceReport

logger = logging.getLogger(__name__)

API_URL = "https://api.anthropic.com/v1/messages"
API_VERSION = "2023-06-01"
DEFAULT_MODEL = "claude-3-5-haiku-latest"


class IssueExplanation(BaseModel):
    """Plain-language explanation of one failed rule."""

    rule_id: str
    explanation: str
    real_world_risk: str
    priority: int


class DeviceExplanation(BaseModel):
    """All explanations for one (anonymized) device."""

    device: str
    issues: list[IssueExplanation]


class ExplanationReport(BaseModel):
    """Full AI response: per-device issues plus an executive summary."""

    devices: list[DeviceExplanation]
    executive_summary: str


class AIError(Exception):
    """The AI call failed or returned unusable output."""


def _payload(reports: list[DeviceReport], lang: str) -> dict:
    """Anonymized failed-rules-only payload. No configs, IPs, or hostnames."""
    devices = []
    for index, report in enumerate(reports, start=1):
        failed = [
            {
                "rule_id": r.rule_id,
                "title": r.title,
                "severity": r.severity,
                "remediation": r.remediation,
            }
            for r in report.failed
        ]
        if failed:
            devices.append({"device": f"device-{index}", "failed_rules": failed})
    return {"language": lang, "devices": devices}


def _cache_path(cache_dir: Path, payload: dict) -> Path:
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")
    ).hexdigest()[:24]
    return cache_dir / f"{digest}.json"


def _build_prompt(payload: dict) -> str:
    language = (
        "Arabic (Egyptian-friendly Modern Standard Arabic)"
        if payload["language"] == "ar"
        else "English"
    )
    return (
        "You are a senior network security engineer. Below are failed compliance "
        "rules per device (devices are anonymized). Return ONLY a JSON object, no "
        "markdown fences, with this exact shape:\n"
        '{"devices": [{"device": "device-1", "issues": [{"rule_id": "...", '
        '"explanation": "plain-language explanation", "real_world_risk": '
        '"what an attacker could actually do", "priority": 1}]}], '
        '"executive_summary": "5-7 lines for non-technical managers: overall '
        'posture, top 3 risks, recommended next steps"}\n'
        f"Write everything in {language}. Order issues by priority (1 = fix first).\n"
        f"Failed rules:\n{json.dumps(payload['devices'], indent=2)}"
    )


def _call_claude(prompt: str, api_key: str, model: str) -> str:
    body = json.dumps(
        {
            "model": model,
            "max_tokens": 2048,
            "messages": [{"role": "user", "content": prompt}],
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        API_URL,
        data=body,
        headers={
            "content-type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": API_VERSION,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            data = json.loads(response.read().decode("utf-8"))
    except OSError as exc:
        raise AIError(f"Claude API call failed: {exc}") from exc
    try:
        return str(data["content"][0]["text"])
    except (KeyError, IndexError, TypeError) as exc:
        raise AIError(f"unexpected Claude API response: {data!r}") from exc


def _parse_report(text: str) -> ExplanationReport:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`")
        if cleaned.startswith("json"):
            cleaned = cleaned[4:]
    try:
        return ExplanationReport.model_validate_json(cleaned)
    except ValueError as exc:
        raise AIError(f"Claude returned invalid JSON: {exc}") from exc


def explain(
    reports: list[DeviceReport],
    *,
    lang: str = "en",
    api_key: str | None = None,
    cache_dir: str | Path = "data/ai_cache",
    model: str | None = None,
) -> ExplanationReport | None:
    """Explain failed rules, or None when no API key is configured.

    Cached by the hash of the anonymized failed-rules set: identical findings
    never cost a second API call.
    """
    key = api_key or os.getenv("ANTHROPIC_API_KEY")
    if not key:
        logger.info("ANTHROPIC_API_KEY not set; skipping AI explanations")
        return None
    payload = _payload(reports, lang)
    if not payload["devices"]:
        return ExplanationReport(devices=[], executive_summary="All checks passed.")
    cache = Path(cache_dir)
    cache_file = _cache_path(cache, payload)
    if cache_file.is_file():
        logger.info("AI explanation cache hit: %s", cache_file.name)
        return ExplanationReport.model_validate_json(cache_file.read_text(encoding="utf-8"))

    chosen_model = model or os.getenv("NETGUARD_AI_MODEL") or DEFAULT_MODEL
    report = _parse_report(_call_claude(_build_prompt(payload), key, chosen_model))
    # de-anonymize device labels for local display
    real_names = [r.device for r in reports if r.failed]
    for device_exp in report.devices:
        try:
            index = int(device_exp.device.rsplit("-", 1)[1]) - 1
            device_exp.device = real_names[index]
        except (ValueError, IndexError):
            pass
    cache.mkdir(parents=True, exist_ok=True)
    cache_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return report
