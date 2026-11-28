"""Telegram inline-button approval with a scripted Bot API."""

from netguard.remediation.approval import TelegramApproval


class ScriptedAPI:
    def __init__(self, decisions: list[str]) -> None:
        self.decisions = decisions
        self.sent: list[dict] = []

    def post(self, method: str, payload: dict) -> dict:
        if method == "sendMessage":
            self.sent.append(payload)
            return {"ok": True, "result": {"message_id": 1}}
        # getUpdates
        if self.decisions:
            nonce = self.decisions.pop(0)
            return {"ok": True, "result": [
                {"update_id": 5, "callback_query": {"data": f"ngfix:{nonce}"}}
            ]}
        return {"ok": True, "result": []}


def _approval(api: ScriptedAPI) -> TelegramApproval:
    approval = TelegramApproval("tok", "chat", timeout=1, poll=0.01)
    approval._post = api.post  # type: ignore[method-assign]
    return approval


def _scripted(decision: str) -> ScriptedAPI:
    """API that answers the callback for whatever nonce sendMessage used."""
    api = ScriptedAPI([])
    original = api.post

    def post(method, payload):
        result = original(method, payload)
        if method == "sendMessage":
            markup = payload["reply_markup"]
            nonce = markup["inline_keyboard"][0][0]["callback_data"].split(":")[1]
            api.decisions.append(f"{nonce}:{decision}")
        return result

    api.post = post  # type: ignore[method-assign]
    return api


def test_approve() -> None:
    api = _scripted("yes")
    assert _approval(api).request("r1", "rule-1", "do the thing") is True
    assert "NetGuard fix approval" in api.sent[0]["text"]


def test_deny() -> None:
    assert _approval(_scripted("no")).request("r1", "rule-1", "x") is False


def test_timeout_returns_false() -> None:
    assert _approval(ScriptedAPI([])).request("r1", "rule-1", "x") is False
