"""Telegram alerts via the Bot API (no extra dependencies)."""

from __future__ import annotations

import json
import os
import urllib.request

from .base import Alerter, AlertError

TOKEN_ENV = "NETGUARD_TELEGRAM_BOT_TOKEN"
CHAT_ENV = "NETGUARD_TELEGRAM_CHAT_ID"


class TelegramAlerter(Alerter):
    """Sends messages to a Telegram chat through a bot."""

    name = "telegram"

    def __init__(self, token: str | None = None, chat_id: str | None = None) -> None:
        self.token: str = token if token is not None else os.getenv(TOKEN_ENV, "")
        self.chat_id: str = chat_id if chat_id is not None else os.getenv(CHAT_ENV, "")
        if not self.token or not self.chat_id:
            raise AlertError(f"telegram needs {TOKEN_ENV} and {CHAT_ENV}")

    @staticmethod
    def configured() -> bool:
        return bool(os.getenv(TOKEN_ENV) and os.getenv(CHAT_ENV))

    def send(self, subject: str, message: str) -> None:
        url = f"https://api.telegram.org/bot{self.token}/sendMessage"
        payload = json.dumps(
            {"chat_id": self.chat_id, "text": f"{subject}\n\n{message}"}
        ).encode("utf-8")
        request = urllib.request.Request(
            url, data=payload, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                if response.status != 200:
                    raise AlertError(f"telegram returned HTTP {response.status}")
        except OSError as exc:
            raise AlertError(f"telegram send failed: {exc}") from exc
