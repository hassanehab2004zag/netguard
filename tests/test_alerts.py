"""Alert channels with mocked network I/O."""

import json
import urllib.request

import pytest

from netguard.alerts import configured_alerters, send_alerts
from netguard.alerts.base import Alerter, AlertError
from netguard.alerts.email import EmailAlerter
from netguard.alerts.slack import SlackAlerter
from netguard.alerts.telegram import TelegramAlerter


class _FakeResponse:
    def __init__(self, status: int = 200) -> None:
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a) -> None:
        return None


def test_telegram_payload(monkeypatch) -> None:
    sent = {}

    def fake_urlopen(request, timeout=0):
        sent["url"] = request.full_url
        sent["body"] = json.loads(request.data.decode())
        return _FakeResponse(200)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    alerter = TelegramAlerter(token="tok123", chat_id="chat9")
    alerter.send("Subject", "Body text")
    assert sent["url"] == "https://api.telegram.org/bottok123/sendMessage"
    assert sent["body"] == {"chat_id": "chat9", "text": "Subject\n\nBody text"}


def test_telegram_error_on_bad_status(monkeypatch) -> None:
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda request, timeout=0: _FakeResponse(500)
    )
    with pytest.raises(AlertError):
        TelegramAlerter(token="t", chat_id="c").send("s", "m")


def test_slack_payload(monkeypatch) -> None:
    sent = {}

    def fake_urlopen(request, timeout=0):
        sent["body"] = json.loads(request.data.decode())
        return _FakeResponse(200)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    SlackAlerter(webhook_url="https://hooks.slack.com/x").send("Sub", "Msg")
    assert sent["body"] == {"text": "*Sub*\nMsg"}


def test_email_uses_smtp(monkeypatch) -> None:
    calls = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=0):
            calls["connect"] = (host, port)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return None

        def starttls(self):
            calls["tls"] = True

        def login(self, user, password):
            calls["login"] = user

        def send_message(self, mail):
            calls["to"] = mail["To"]
            calls["subject"] = mail["Subject"]

    monkeypatch.setattr("smtplib.SMTP", FakeSMTP)
    alerter = EmailAlerter(
        host="smtp.example.com", port=587, username="u", password="p",
        sender="netguard@example.com", recipients=["ops@example.com"],
    )
    alerter.send("Drift", "details")
    assert calls["connect"] == ("smtp.example.com", 587)
    assert calls["tls"] and calls["login"] == "u"
    assert calls["to"] == "ops@example.com"
    assert calls["subject"] == "Drift"


def test_configured_alerters_from_env(monkeypatch) -> None:
    for var in (
        "NETGUARD_TELEGRAM_BOT_TOKEN", "NETGUARD_TELEGRAM_CHAT_ID",
        "NETGUARD_SLACK_WEBHOOK_URL", "NETGUARD_SMTP_HOST",
        "NETGUARD_EMAIL_FROM", "NETGUARD_EMAIL_TO",
    ):
        monkeypatch.delenv(var, raising=False)
    assert configured_alerters() == []
    monkeypatch.setenv("NETGUARD_TELEGRAM_BOT_TOKEN", "t")
    monkeypatch.setenv("NETGUARD_TELEGRAM_CHAT_ID", "c")
    assert [a.name for a in configured_alerters()] == ["telegram"]


def test_send_alerts_collects_failures() -> None:
    class Boom(Alerter):
        name = "boom"

        def send(self, subject: str, message: str) -> None:
            raise AlertError("nope")

    outcomes = send_alerts("s", "m", [Boom()])
    assert outcomes == {"boom": "nope"}
