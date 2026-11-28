"""Slack alerts via an incoming webhook (no extra dependencies)."""

from __future__ import annotations

import json
import os
import urllib.request

from .base import Alerter, AlertError

WEBHOOK_ENV = "NETGUARD_SLACK_WEBHOOK_URL"


class SlackAlerter(Alerter):
    """Posts messages to a Slack incoming webhook."""

    name = "slack"

    def __init__(self, webhook_url: str | None = None) -> None:
        self.webhook_url: str = (
            webhook_url if webhook_url is not None else os.getenv(WEBHOOK_ENV, "")
        )
        if not self.webhook_url:
            raise AlertError(f"slack needs {WEBHOOK_ENV}")

    @staticmethod
    def configured() -> bool:
        return bool(os.getenv(WEBHOOK_ENV))

    def send(self, subject: str, message: str) -> None:
        payload = json.dumps({"text": f"*{subject}*\n{message}"}).encode("utf-8")
        request = urllib.request.Request(
            self.webhook_url, data=payload, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                if response.status != 200:
                    raise AlertError(f"slack returned HTTP {response.status}")
        except OSError as exc:
            raise AlertError(f"slack send failed: {exc}") from exc
