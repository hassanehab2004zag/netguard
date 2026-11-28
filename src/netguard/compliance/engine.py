"""The compliance engine: load YAML rules, evaluate configs, score devices."""

from __future__ import annotations

import logging
import re
from pathlib import Path

import yaml

from ..models import Device
from .models import (
    SEVERITY_WEIGHTS,
    DeviceReport,
    MatchType,
    Rule,
    RuleResult,
)

logger = logging.getLogger(__name__)


class ComplianceError(Exception):
    """Raised for missing or invalid rule files."""


def load_rules(rules_dir: str | Path) -> list[Rule]:
    """Load every rules/*.yaml file. Duplicate rule ids are rejected."""
    directory = Path(rules_dir)
    if not directory.is_dir():
        raise ComplianceError(f"rules directory not found: {directory}")
    rules: list[Rule] = []
    for path in sorted(directory.glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for entry in data.get("rules", []):
            rules.append(Rule.model_validate(entry))
    if not rules:
        raise ComplianceError(f"no rules found in {directory}")
    ids = [r.id for r in rules]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise ComplianceError(f"duplicate rule ids: {', '.join(duplicates)}")
    logger.info("loaded %d rules from %s", len(rules), directory)
    return rules


def rules_for(rules: list[Rule], vendor: str) -> list[Rule]:
    """Rules applying to a vendor: its own rules plus vendor-agnostic ones."""
    return [r for r in rules if r.vendor in (vendor, "all")]


def _normalize(text: str) -> str:
    """Collapse whitespace so block matching survives indentation drift."""
    return " ".join(text.split())


def evaluate_rule(rule: Rule, config: str) -> RuleResult:
    """Evaluate one rule against one config text."""
    detail: str | None = None
    if rule.match_type is MatchType.REGEX_PRESENT:
        passed = re.search(rule.pattern, config, re.MULTILINE) is not None
        if not passed:
            detail = "required pattern not found"
    elif rule.match_type is MatchType.REGEX_ABSENT:
        hits = [
            line.strip()
            for line in config.splitlines()
            if re.search(rule.pattern, line)
        ]
        passed = not hits
        if hits:
            detail = "found: " + " | ".join(hits[:3])
    else:  # CONTAINS_BLOCK
        passed = _normalize(rule.pattern) in _normalize(config)
        if not passed:
            detail = "required configuration block missing"
    return RuleResult(
        rule_id=rule.id,
        title=rule.title,
        severity=rule.severity,
        passed=passed,
        detail=detail,
        remediation=rule.remediation,
        title_ar=rule.title_ar,
        remediation_ar=rule.remediation_ar,
    )


def compute_score(results: list[RuleResult]) -> float:
    """Weighted score 0-100: severities weigh low=1, medium=2, high=3, critical=5."""
    total = sum(SEVERITY_WEIGHTS[r.severity] for r in results)
    if total == 0:
        return 100.0
    earned = sum(SEVERITY_WEIGHTS[r.severity] for r in results if r.passed)
    return round(100.0 * earned / total, 1)


def audit_device(device: Device, config: str, rules: list[Rule]) -> DeviceReport:
    """Evaluate all applicable rules for one device and compute its score."""
    applicable = rules_for(rules, device.vendor)
    results = [evaluate_rule(rule, config) for rule in applicable]
    return DeviceReport(
        device=device.name,
        vendor=device.vendor,
        score=compute_score(results),
        results=results,
    )
