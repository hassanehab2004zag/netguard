"""NetGuard command-line interface."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Optional

import typer

from . import __version__
from .collectors.parallel import collect_all
from .compliance.engine import ComplianceError, audit_device, load_rules
from .git_store import GitStore, GitStoreError
from .inventory import InventoryError, find_device, load_inventory
from .logging_config import setup_logging
from .models import CollectStatus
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

    store = GitStore(data_dir)
    results = collect_all(devices, resolve_credentials, workers=workers)
    failures = 0
    for result in results:
        if result.status is CollectStatus.OK and result.config is not None:
            saved = store.save(result.device, mask_secrets(result.config))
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

        text = render_html(reports, overall)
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
