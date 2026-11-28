"""Alert routing: pick the channels configured via env vars and fan out."""

from __future__ import annotations

import logging

from .base import Alerter, AlertError
from .email import EmailAlerter
from .slack import SlackAlerter
from .telegram import TelegramAlerter

logger = logging.getLogger(__name__)

__all__ = [
    "Alerter",
    "AlertError",
    "EmailAlerter",
    "SlackAlerter",
    "TelegramAlerter",
    "configured_alerters",
    "send_alerts",
]


def configured_alerters() -> list[Alerter]:
    """Instantiate every alerter whose env vars are present."""
    alerters: list[Alerter] = []
    for cls in (TelegramAlerter, SlackAlerter, EmailAlerter):
        if cls.configured():
            try:
                alerters.append(cls())
            except AlertError as exc:
                logger.warning("alerter %s disabled: %s", cls.name, exc)
    return alerters


def send_alerts(
    subject: str, message: str, alerters: list[Alerter] | None = None
) -> dict[str, str]:
    """Send to all configured channels. Returns channel -> 'ok' or the error."""
    outcomes: dict[str, str] = {}
    for alerter in alerters if alerters is not None else configured_alerters():
        try:
            alerter.send(subject, message)
            outcomes[alerter.name] = "ok"
        except AlertError as exc:
            logger.error("alert via %s failed: %s", alerter.name, exc)
            outcomes[alerter.name] = str(exc)
    return outcomes
