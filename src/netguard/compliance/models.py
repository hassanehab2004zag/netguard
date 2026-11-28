"""Compliance rule and result models."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 5,
}


class MatchType(StrEnum):
    REGEX_PRESENT = "regex_present"  # config must contain a match
    REGEX_ABSENT = "regex_absent"  # config must NOT contain a match
    CONTAINS_BLOCK = "contains_block"  # config must contain this exact block


class FixBlock(BaseModel):
    """Optional auto-remediation attached to a rule (Phase 5)."""

    commands: list[str]
    risk: Literal["safe", "risky"] = "risky"
    rollback: list[str] = Field(default_factory=list)


class Rule(BaseModel):
    """One compliance rule. Adding a rule never requires code changes."""

    id: str
    title: str
    severity: Severity
    vendor: str  # a Vendor value, or "all"
    match_type: MatchType
    pattern: str
    remediation: str
    title_ar: str | None = None
    remediation_ar: str | None = None
    fix: FixBlock | None = None


class RuleResult(BaseModel):
    """Outcome of evaluating one rule against one config."""

    rule_id: str
    title: str
    severity: Severity
    passed: bool
    detail: str | None = None
    remediation: str
    title_ar: str | None = None
    remediation_ar: str | None = None


class DeviceReport(BaseModel):
    """Compliance outcome for one device."""

    device: str
    vendor: str
    score: float
    results: list[RuleResult]
    audited_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def failed(self) -> list[RuleResult]:
        return [r for r in self.results if not r.passed]
