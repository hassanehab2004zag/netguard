"""Alert channel contract."""

from __future__ import annotations

from abc import ABC, abstractmethod


class AlertError(Exception):
    """An alert channel failed to deliver."""


class Alerter(ABC):
    """One alert destination (Telegram, Slack, email, ...)."""

    name: str

    @abstractmethod
    def send(self, subject: str, message: str) -> None:
        """Deliver a message, or raise AlertError."""
