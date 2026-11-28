"""Render audit results as a clean, responsive HTML report."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..compliance.models import DeviceReport, Severity

TEMPLATE_DIR = Path(__file__).parent / "templates"
SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]


def _status_color(score: float) -> str:
    if score >= 90:
        return "green"
    if score >= 70:
        return "yellow"
    return "red"


def render_html(
    reports: list[DeviceReport],
    overall: float,
    ai_insights: object = None,
    lang: str = "en",
) -> str:
    """Render the full HTML report for a set of device audit reports."""
    env = Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        autoescape=select_autoescape(("html", "j2")),
    )
    template = env.get_template("report.html.j2")
    devices = []
    for report in sorted(reports, key=lambda r: r.score):
        grouped: dict[str, list] = defaultdict(list)
        for result in report.failed:
            grouped[result.severity].append(result)
        devices.append(
            {
                "report": report,
                "color": _status_color(report.score),
                "failed_by_severity": [
                    (sev, grouped[sev]) for sev in SEVERITY_ORDER if grouped[sev]
                ],
            }
        )
    return template.render(
        overall=overall,
        overall_color=_status_color(overall),
        devices=devices,
        generated_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        ai_insights=ai_insights,
        lang=lang if lang in ("en", "ar") else "en",
    )
