"""NetGuard command-line interface."""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Optional

import typer

from . import __version__
from .alerts import configured_alerters, send_alerts
from .alerts.base import Alerter
from .collectors.parallel import collect_all
from .compliance.engine import ComplianceError, audit_device, load_rules
from .git_store import GitStore, GitStoreError, SaveResult
from .inventory import InventoryError, find_device, load_inventory
from .logging_config import setup_logging
from .models import CollectResult, CollectStatus, Device
from .remediation import FixStatus, apply_fix
from .sanitize import mask_secrets
from .settings import load_dotenv, resolve_credentials

app = typer.Typer(
    help="NetGuard: network config backup, compliance auditing, drift detection.",
    no_args_is_help=True,
)

DEFAULT_INVENTORY = Path("inventory/devices.yaml")
DEFAULT_DATA_DIR = Path("data")
DEFAULT_ENV_FILE = Path(".env")
DEFAULT_RULES_DIR = Path("rules")


def _version(value: bool) -> None:
    if value:
        typer.echo(f"netguard {__version__}")
        raise typer.Exit


@app.callback()
def main(
    version: Optional[bool] = typer.Option(  # noqa: UP045
        None, "--version", callback=_version, is_eager=True, help="Show version and exit."
    ),
) -> None:
    """Set up logging before any command runs."""
    setup_logging()


@app.command()
def backup(
    device: Optional[str] = typer.Option(  # noqa: UP045
        None, "--device", "-d", help="Back up a single device by name."
    ),
    inventory: Path = typer.Option(DEFAULT_INVENTORY, "--inventory", "-i"),
    data_dir: Path = typer.Option(DEFAULT_DATA_DIR, "--data-dir"),
    env_file: Path = typer.Option(DEFAULT_ENV_FILE, "--env-file"),
    workers: int = typer.Option(10, "--workers", "-w", min=1, max=50),
) -> None:
    """Pull running configs and commit any changes to the local Git store."""
    load_dotenv(env_file)
    try:
        devices = load_inventory(inventory)
        if device:
            devices = [find_device(devices, device)]
    except InventoryError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc

    failures = 0
    for result, saved in backup_once(devices, data_dir, workers):
        if saved is not None:
            state = f"committed {saved.commit_hash}" if saved.committed else "unchanged"
            typer.secho(
                f"[ok] {result.device}: {state} ({result.duration_s}s)", fg=typer.colors.GREEN
            )
        else:
            failures += 1
            typer.secho(
                f"[{result.status.value}] {result.device}: {result.error}", fg=typer.colors.RED
            )
    if failures:
        raise typer.Exit(code=1)


def backup_once(
    devices: list[Device], data_dir: Path, workers: int
) -> list[tuple[CollectResult, SaveResult | None]]:
    """Collect, sanitize, and store every device. Shared by backup and watch."""
    store = GitStore(data_dir)
    outcomes: list[tuple[CollectResult, SaveResult | None]] = []
    for result in collect_all(devices, resolve_credentials, workers=workers):
        saved = None
        if result.status is CollectStatus.OK and result.config is not None:
            saved = store.save(result.device, mask_secrets(result.config))
        outcomes.append((result, saved))
    return outcomes


def parse_interval(text: str) -> int:
    """Parse '30m', '10s', '1h' into seconds."""
    match = re.fullmatch(r"(\d+)\s*([smh])", text.strip().lower())
    if not match:
        raise ValueError(f"bad interval '{text}' (use e.g. 30s, 30m, 1h)")
    amount, unit = int(match.group(1)), match.group(2)
    return amount * {"s": 1, "m": 60, "h": 3600}[unit]


def watch_cycle(
    devices: list[Device], data_dir: Path, workers: int, alerters: list[Alerter]
) -> list[tuple[CollectResult, SaveResult | None]]:
    """One backup pass; sends a drift alert for every device that changed."""
    outcomes = backup_once(devices, data_dir, workers)
    for result, saved in outcomes:
        if saved is not None and saved.committed:
            send_alerts(
                f"NetGuard drift: {result.device} config changed",
                f"Device: {result.device}\n{saved.diff_stat}\ncommit: {saved.commit_hash}",
                alerters,
            )
    return outcomes


@app.command()
def watch(
    interval: str = typer.Option("30m", "--interval", help="Poll interval: 30s, 30m, 1h..."),
    inventory: Path = typer.Option(DEFAULT_INVENTORY, "--inventory", "-i"),
    data_dir: Path = typer.Option(DEFAULT_DATA_DIR, "--data-dir"),
    env_file: Path = typer.Option(DEFAULT_ENV_FILE, "--env-file"),
    workers: int = typer.Option(10, "--workers", "-w", min=1, max=50),
) -> None:
    """Scheduled backup loop with drift alerts on Telegram/Slack/email."""
    load_dotenv(env_file)
    try:
        seconds = parse_interval(interval)
        devices = load_inventory(inventory)
    except (ValueError, InventoryError) as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc
    alerters = configured_alerters()
    if not alerters:
        typer.secho(
            "warning: no alert channel configured "
            "(set NETGUARD_TELEGRAM_*, NETGUARD_SLACK_WEBHOOK_URL or NETGUARD_SMTP_*)",
            fg=typer.colors.YELLOW,
        )
    typer.echo(f"watching {len(devices)} device(s) every {interval} - Ctrl+C to stop")
    try:
        while True:
            for result, saved in watch_cycle(devices, data_dir, workers, alerters):
                if saved is not None and saved.committed:
                    typer.secho(
                        f"[drift] {result.device}: commit {saved.commit_hash}",
                        fg=typer.colors.YELLOW,
                    )
            time.sleep(seconds)
    except KeyboardInterrupt:
        typer.echo("stopped.")


def run_audits(
    inventory: Path, data_dir: Path, rules_dir: Path, device: str | None
) -> tuple[list, list[str]]:
    """Audit every stored device config against the rules. Shared by CLI and web."""
    devices = load_inventory(inventory)
    if device:
        devices = [find_device(devices, device)]
    rules = load_rules(rules_dir)
    store = GitStore(data_dir)
    reports, skipped = [], []
    for dev in devices:
        config = store.current(dev.name)
        if config is None:
            skipped.append(dev.name)
            continue
        reports.append(audit_device(dev, config, rules))
    return reports, skipped


@app.command()
def audit(
    device: Optional[str] = typer.Option(  # noqa: UP045
        None, "--device", "-d", help="Audit a single device by name."
    ),
    fmt: str = typer.Option("json", "--format", "-f", help="Output format: json|html"),
    inventory: Path = typer.Option(DEFAULT_INVENTORY, "--inventory", "-i"),
    data_dir: Path = typer.Option(DEFAULT_DATA_DIR, "--data-dir"),
    rules_dir: Path = typer.Option(DEFAULT_RULES_DIR, "--rules"),
    output: Optional[Path] = typer.Option(  # noqa: UP045
        None, "--output", "-o", help="Write the report to a file instead of stdout."
    ),
    explain_ai: bool = typer.Option(
        False, "--explain", help="Add AI insights to the HTML report (needs ANTHROPIC_API_KEY)."
    ),
) -> None:
    """Score stored configs against the compliance rules."""
    import json

    try:
        reports, skipped = run_audits(inventory, data_dir, rules_dir, device)
    except (InventoryError, ComplianceError) as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc
    for name in skipped:
        typer.secho(f"[skip] {name}: no stored config (run backup first)", fg=typer.colors.YELLOW)
    overall = round(sum(r.score for r in reports) / len(reports), 1) if reports else 0.0
    if fmt == "json":
        payload = {
            "overall_score": overall,
            "devices": [r.model_dump(mode="json") for r in reports],
        }
        text = json.dumps(payload, indent=2)
    elif fmt == "html":
        from .reporting.report import render_html

        insights = None
        if explain_ai:
            from .ai import AIError
            from .ai import explain as ai_explain

            try:
                insights = ai_explain(reports, cache_dir=data_dir / "ai_cache")
            except AIError as exc:
                typer.secho(f"warning: AI insights skipped: {exc}", fg=typer.colors.YELLOW)
        text = render_html(reports, overall, insights)
    else:
        typer.secho(f"error: unknown format '{fmt}' (use json|html)", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    if output:
        output.write_text(text, encoding="utf-8")
        typer.secho(f"report written to {output}", fg=typer.colors.GREEN)
    else:
        typer.echo(text)
    worst = [r for r in reports if r.score < 100.0]
    if worst:
        raise typer.Exit(code=1)


@app.command()
def fix(
    device: str = typer.Argument(..., help="Device name."),
    rule_id: Optional[str] = typer.Option(  # noqa: UP045
        None, "--rule", help="Fix one rule only (by id)."
    ),
    apply: bool = typer.Option(False, "--apply", help="Push changes (default: dry-run)."),
    force: bool = typer.Option(False, "--force", help="Allow risky fixes."),
    telegram_approval: bool = typer.Option(
        False, "--telegram-approval", help="Approve risky fixes via Telegram buttons."
    ),
    inventory: Path = typer.Option(DEFAULT_INVENTORY, "--inventory", "-i"),
    data_dir: Path = typer.Option(DEFAULT_DATA_DIR, "--data-dir"),
    rules_dir: Path = typer.Option(DEFAULT_RULES_DIR, "--rules"),
    env_file: Path = typer.Option(DEFAULT_ENV_FILE, "--env-file"),
) -> None:
    """Auto-remediate failed rules. Dry-run unless --apply; risky needs --force."""
    import os

    load_dotenv(env_file)
    try:
        dev = find_device(load_inventory(inventory), device)
        rules = load_rules(rules_dir)
    except (InventoryError, ComplianceError) as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc
    config = GitStore(data_dir).current(dev.name)
    if config is None:
        typer.secho(
            f"error: no stored config for '{device}' (run backup first)",
            fg=typer.colors.RED, err=True,
        )
        raise typer.Exit(code=2)

    rule_map = {r.id: r for r in rules}
    failed = [r for r in audit_device(dev, config, rules).failed]
    fixable = [rule_map[f.rule_id] for f in failed if rule_map[f.rule_id].fix is not None]
    if rule_id:
        if rule_id not in {f.rule_id for f in failed}:
            typer.secho(f"rule '{rule_id}' is not failing on {device}", fg=typer.colors.YELLOW)
            raise typer.Exit(code=0)
        fixable = [r for r in fixable if r.id == rule_id]
    if not fixable:
        typer.echo("nothing fixable (no failed rules with a fix block)")
        raise typer.Exit(code=0)

    approval = None
    if telegram_approval:
        from .remediation.approval import TelegramApproval

        token = os.getenv("NETGUARD_TELEGRAM_BOT_TOKEN")
        chat = os.getenv("NETGUARD_TELEGRAM_CHAT_ID")
        if not token or not chat:
            typer.secho(
                "error: telegram approval needs NETGUARD_TELEGRAM_BOT_TOKEN "
                "and NETGUARD_TELEGRAM_CHAT_ID",
                fg=typer.colors.RED, err=True,
            )
            raise typer.Exit(code=2)
        approval = TelegramApproval(token, chat)

    who = os.getenv("USER") or os.getenv("USERNAME") or "netguard"
    exit_code = 0
    for rule in fixable:
        assert rule.fix is not None
        risky = rule.fix.risk == "risky"
        if apply and risky:
            if not force:
                typer.secho(f"[skip] {rule.id}: risky, needs --force", fg=typer.colors.YELLOW)
                continue
            approved = (
                approval.request(dev.name, rule.id, "; ".join(rule.fix.commands))
                if approval is not None
                else typer.confirm(f"Apply RISKY fix '{rule.id}' to {device}?", default=False)
            )
            if not approved:
                typer.secho(f"[denied] {rule.id}", fg=typer.colors.YELLOW)
                continue
        outcome = apply_fix(dev, rule, data_dir=data_dir, who=who, dry_run=not apply)
        color = {
            FixStatus.DRY_RUN: typer.colors.CYAN,
            FixStatus.APPLIED: typer.colors.GREEN,
            FixStatus.ROLLED_BACK: typer.colors.RED,
            FixStatus.FAILED: typer.colors.RED,
        }[outcome.status]
        typer.secho(f"[{outcome.status.value}] {rule.id}: {outcome.detail}", fg=color)
        if outcome.status in (FixStatus.ROLLED_BACK, FixStatus.FAILED):
            exit_code = 1
    if exit_code:
        raise typer.Exit(code=exit_code)


@app.command()
def explain(
    device: Optional[str] = typer.Option(  # noqa: UP045
        None, "--device", "-d", help="Explain one device only."
    ),
    lang: str = typer.Option("en", "--lang", help="Report language: en|ar"),
    inventory: Path = typer.Option(DEFAULT_INVENTORY, "--inventory", "-i"),
    data_dir: Path = typer.Option(DEFAULT_DATA_DIR, "--data-dir"),
    rules_dir: Path = typer.Option(DEFAULT_RULES_DIR, "--rules"),
    env_file: Path = typer.Option(DEFAULT_ENV_FILE, "--env-file"),
) -> None:
    """Plain-language AI explanation of failed rules (needs ANTHROPIC_API_KEY).

    Only failed-rule metadata is sent - never configs, IPs, or hostnames.
    """
    load_dotenv(env_file)
    try:
        reports, _skipped = run_audits(inventory, data_dir, rules_dir, device)
    except (InventoryError, ComplianceError) as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc
    from .ai import AIError
    from .ai import explain as ai_explain

    try:
        insights = ai_explain(reports, lang=lang, cache_dir=data_dir / "ai_cache")
    except AIError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
    if insights is None:
        typer.secho(
            "ANTHROPIC_API_KEY not set - AI explanations are optional and skipped.",
            fg=typer.colors.YELLOW,
        )
        raise typer.Exit(code=0)
    typer.secho("Executive summary", bold=True)
    typer.echo(insights.executive_summary)
    for dev in insights.devices:
        typer.secho(f"\n{dev.device}", bold=True)
        for issue in sorted(dev.issues, key=lambda i: i.priority):
            typer.echo(f"  #{issue.priority} {issue.rule_id}: {issue.explanation}")
            typer.echo(f"      risk: {issue.real_world_risk}")


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
    inventory: Path = typer.Option(DEFAULT_INVENTORY, "--inventory", "-i"),
    data_dir: Path = typer.Option(DEFAULT_DATA_DIR, "--data-dir"),
    rules_dir: Path = typer.Option(DEFAULT_RULES_DIR, "--rules"),
) -> None:
    """Run the web dashboard (basic auth via NETGUARD_WEB_USERNAME/PASSWORD)."""
    import os

    import uvicorn

    from .web.app import create_app

    if "NETGUARD_WEB_PASSWORD" not in os.environ:
        typer.secho(
            "warning: NETGUARD_WEB_PASSWORD not set; using default admin/netguard",
            fg=typer.colors.YELLOW,
        )
    uvicorn.run(create_app(data_dir, inventory, rules_dir), host=host, port=port)


@app.command()
def diff(
    device: str = typer.Argument(..., help="Device name."),
    since: Optional[str] = typer.Option(  # noqa: UP045
        None, "--since", help="ISO date/datetime, e.g. 2026-11-01"
    ),
    data_dir: Path = typer.Option(DEFAULT_DATA_DIR, "--data-dir"),
) -> None:
    """Show config drift for a device since a date (default: full history)."""
    since_dt = None
    if since:
        try:
            since_dt = datetime.fromisoformat(since)
        except ValueError:
            typer.secho(f"error: bad --since value: {since}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=2) from None
        if since_dt.tzinfo is None:
            since_dt = since_dt.replace(tzinfo=UTC)
    try:
        output = GitStore(data_dir).diff_since(device, since_dt)
    except GitStoreError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(output if output.strip() else "no changes")
