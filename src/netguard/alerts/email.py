"""Email alerts over SMTP with STARTTLS (standard library only)."""

from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage

from .base import Alerter, AlertError

HOST_ENV = "NETGUARD_SMTP_HOST"
PORT_ENV = "NETGUARD_SMTP_PORT"
USER_ENV = "NETGUARD_SMTP_USER"
PASS_ENV = "NETGUARD_SMTP_PASSWORD"
FROM_ENV = "NETGUARD_EMAIL_FROM"
TO_ENV = "NETGUARD_EMAIL_TO"


class EmailAlerter(Alerter):
    """Sends alert emails through an SMTP relay."""

    name = "email"

    def __init__(
        self,
        host: str | None = None,
        port: int | None = None,
        username: str | None = None,
        password: str | None = None,
        sender: str | None = None,
        recipients: list[str] | None = None,
    ) -> None:
        self.host: str = host if host is not None else os.getenv(HOST_ENV, "")
        self.port: int = port if port is not None else int(os.getenv(PORT_ENV, "587"))
        self.username: str = username if username is not None else os.getenv(USER_ENV, "")
        self.password: str = password if password is not None else os.getenv(PASS_ENV, "")
        self.sender: str = sender if sender is not None else os.getenv(FROM_ENV, "")
        to = recipients or [
            r.strip() for r in os.getenv(TO_ENV, "").split(",") if r.strip()
        ]
        self.recipients: list[str] = to
        if not self.host or not self.sender or not self.recipients:
            raise AlertError(f"email needs {HOST_ENV}, {FROM_ENV} and {TO_ENV}")

    @staticmethod
    def configured() -> bool:
        return bool(os.getenv(HOST_ENV) and os.getenv(FROM_ENV) and os.getenv(TO_ENV))

    def send(self, subject: str, message: str) -> None:
        mail = EmailMessage()
        mail["Subject"] = subject
        mail["From"] = self.sender
        mail["To"] = ", ".join(self.recipients)
        mail.set_content(message)
        try:
            with smtplib.SMTP(self.host, self.port, timeout=15) as smtp:
                smtp.starttls()
                if self.username:
                    smtp.login(self.username, self.password)
                smtp.send_message(mail)
        except (OSError, smtplib.SMTPException) as exc:
            raise AlertError(f"email send failed: {exc}") from exc
