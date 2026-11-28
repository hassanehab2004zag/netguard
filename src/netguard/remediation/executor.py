"""Apply a rule's fix block: backup first, verify after, roll back on failure."""

from __future__ import annotations

import logging
from collections.abc import Callable
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel

from ..collectors import get_collector
from ..collectors.base import CollectorError
from ..compliance.engine import evaluate_rule
from ..compliance.models import Rule
from ..git_store import GitStore
from ..models import Credentials, Device
from ..settings import resolve_credentials
from .audit_log import log_change
from .push import push_config

logger = logging.getLogger(__name__)

CollectFn = Callable[[Device, Credentials], str]
PushFn = Callable[[Device, Credentials, list[str]], str]


class FixStatus(StrEnum):
    DRY_RUN = "dry_run"
    APPLIED = "applied"
    ROLLED_BACK = "rolled_back"
    FAILED = "failed"


class FixOutcome(BaseModel):
    """Result of one remediation attempt."""

    device: str
    rule_id: str
    status: FixStatus
    detail: str
    commands: list[str]


def _default_collect(device: Device, creds: Credentials) -> str:
    return get_collector(device.vendor).collect(device, creds)


def apply_fix(
    device: Device,
    rule: Rule,
    *,
    data_dir: str | Path,
    who: str,
    dry_run: bool = True,
    collect_fn: CollectFn = _default_collect,
    push_fn: PushFn = push_config,
) -> FixOutcome:
    """Remediate one failed rule on one device.

    dry_run (the default) only reports the commands. A real run takes a
    Git-committed backup, pushes the fix, re-collects to verify reachability
    and rule compliance, and rolls back if either fails.
    """
    if rule.fix is None:
        raise ValueError(f"rule {rule.id} has no fix block")
    commands, rollback = rule.fix.commands, rule.fix.rollback
    who = who or "netguard"
    log = lambda action, status, detail="": log_change(  # noqa: E731
        data_dir,
        {
            "who": who,
            "device": device.name,
            "rule_id": rule.id,
            "risk": rule.fix.risk,
            "action": action,
            "status": status,
            "detail": detail,
        },
    )

    if dry_run:
        log("dry_run", "ok", f"would run: {commands}")
        return FixOutcome(
            device=device.name,
            rule_id=rule.id,
            status=FixStatus.DRY_RUN,
            detail="would run: " + "; ".join(commands),
            commands=commands,
        )

    creds = resolve_credentials(device)
    store = GitStore(data_dir)

    # 1. committed backup before touching anything
    pre = collect_fn(device, creds)
    store.save(device.name, pre)

    # 2. push the fix
    try:
        push_fn(device, creds, commands)
    except CollectorError as exc:
        log("apply", "failed", str(exc))
        return FixOutcome(
            device=device.name, rule_id=rule.id, status=FixStatus.FAILED,
            detail=f"push failed: {exc}", commands=commands,
        )

    # 3. verify: device still reachable AND rule now passes
    try:
        post = collect_fn(device, creds)
    except CollectorError as exc:
        _rollback(device, creds, rollback, push_fn)
        store.save(device.name, _safe_collect(collect_fn, device, creds) or pre)
        log("apply", "rolled_back", f"post-check unreachable: {exc}")
        return FixOutcome(
            device=device.name, rule_id=rule.id, status=FixStatus.ROLLED_BACK,
            detail=f"post-change verification failed ({exc}); rolled back",
            commands=commands,
        )

    if not evaluate_rule(rule, post).passed:
        _rollback(device, creds, rollback, push_fn)
        store.save(device.name, _safe_collect(collect_fn, device, creds) or pre)
        log("apply", "rolled_back", "rule still failing after fix")
        return FixOutcome(
            device=device.name, rule_id=rule.id, status=FixStatus.ROLLED_BACK,
            detail="rule still failing after fix; rolled back",
            commands=commands,
        )

    store.save(device.name, post)
    log("apply", "applied", "verified")
    return FixOutcome(
        device=device.name, rule_id=rule.id, status=FixStatus.APPLIED,
        detail="applied and verified", commands=commands,
    )


def _safe_collect(collect_fn: CollectFn, device: Device, creds: Credentials) -> str | None:
    try:
        return collect_fn(device, creds)
    except CollectorError:
        return None


def _rollback(
    device: Device, creds: Credentials, rollback: list[str], push_fn: PushFn
) -> None:
    if not rollback:
        logger.error("no rollback commands for %s; manual recovery needed", device.name)
        return
    try:
        push_fn(device, creds, rollback)
    except CollectorError:
        logger.exception("rollback push failed on %s; manual recovery needed", device.name)
