"""Optional Telegram inline-button approval for risky fixes."""

from __future__ import annotations

import json
import logging
import secrets
import time
import urllib.parse
import urllib.request

logger = logging.getLogger(__name__)

API = "https://api.telegram.org"


class TelegramApproval:
    """Ask for approval in Telegram: Approve / Deny inline buttons."""

    def __init__(self, token: str, chat_id: str, timeout: int = 120, poll: float = 2.0) -> None:
        self.token = token
        self.chat_id = chat_id
        self.timeout = timeout
        self.poll = poll

    def _post(self, method: str, payload: dict) -> dict:
        url = f"{API}/bot{self.token}/{method}"
        data = urllib.parse.urlencode(
            {k: json.dumps(v) if isinstance(v, (dict, list)) else v for k, v in payload.items()}
        ).encode("utf-8")
        request = urllib.request.Request(url, data=data)
        with urllib.request.urlopen(request, timeout=15) as response:
            return json.loads(response.read().decode("utf-8"))

    def request(self, device: str, rule_id: str, summary: str) -> bool:
        """Send the approval request and poll for the decision. True = approved."""
        nonce = secrets.token_hex(4)
        keyboard = {
            "inline_keyboard": [
                [
                    {"text": "Approve", "callback_data": f"ngfix:{nonce}:yes"},
                    {"text": "Deny", "callback_data": f"ngfix:{nonce}:no"},
                ]
            ]
        }
        self._post(
            "sendMessage",
            {
                "chat_id": self.chat_id,
                "text": f"NetGuard fix approval\nDevice: {device}\nRule: {rule_id}\n{summary}",
                "reply_markup": keyboard,
            },
        )
        offset = 0
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            updates = self._post("getUpdates", {"offset": offset, "timeout": 0}).get("result", [])
            for update in updates:
                offset = max(offset, update["update_id"] + 1)
                callback = update.get("callback_query")
                if not callback:
                    continue
                data = callback.get("data", "")
                if data == f"ngfix:{nonce}:yes":
                    return True
                if data == f"ngfix:{nonce}:no":
                    return False
            time.sleep(self.poll)
        logger.warning("approval for %s/%s timed out", device, rule_id)
        return False
