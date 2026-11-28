"""FastAPI dashboard: overview, device detail, drift timeline, REST API."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from starlette.requests import Request

from ..cli import run_audits
from ..git_store import GitStore
from ..inventory import load_inventory
from ..remediation import read_log
from .db import Store
from .i18n import strings

TEMPLATE_DIR = Path(__file__).parent / "templates"


def create_app(
    data_dir: Path,
    inventory_path: Path = Path("inventory/devices.yaml"),
    rules_dir: Path = Path("rules"),
) -> FastAPI:
    """Build the dashboard app. All routes require HTTP basic auth."""
    app = FastAPI(title="NetGuard", docs_url=None, redoc_url=None)
    store = Store(Path(data_dir) / "netguard.db")
    templates = Jinja2Templates(directory=TEMPLATE_DIR)
    security = HTTPBasic()
    expected_user = os.getenv("NETGUARD_WEB_USERNAME", "admin")
    expected_password = os.getenv("NETGUARD_WEB_PASSWORD", "netguard")

    def auth(credentials: HTTPBasicCredentials = Depends(security)) -> str:
        ok = secrets.compare_digest(
            credentials.username.encode(), expected_user.encode()
        ) and secrets.compare_digest(credentials.password.encode(), expected_password.encode())
        if not ok:
            raise HTTPException(
                status_code=401, detail="bad credentials",
                headers={"WWW-Authenticate": "Basic"},
            )
        return credentials.username

    def _latest_payload() -> dict:
        return store.latest_payload()

    @app.get("/")
    def overview(request: Request, user: str = Depends(auth), lang: str = "en"):
        return templates.TemplateResponse(
            request,
            "overview.html",
            {"data": _latest_payload(), "user": user, "lang": lang, "t": strings(lang)},
        )

    @app.get("/devices/{name}")
    def device_detail(
        request: Request, name: str, user: str = Depends(auth), lang: str = "en"
    ):
        git = GitStore(data_dir)
        diff = ""
        try:
            diff = git.diff_since(name)
        except Exception:
            diff = ""
        return templates.TemplateResponse(
            request,
            "device.html",
            {"name": name, "diff": diff, "user": user, "lang": lang, "t": strings(lang)},
        )

    @app.get("/drift")
    def drift(request: Request, user: str = Depends(auth), lang: str = "en"):
        git = GitStore(data_dir)
        timeline = []
        for name in git.history_devices():
            for commit in git.history(name, max_count=20):
                timeline.append({"device": name, **commit})
        timeline.sort(key=lambda c: c["time"], reverse=True)
        return templates.TemplateResponse(
            request,
            "drift.html",
            {
                "timeline": timeline,
                "changes": read_log(data_dir),
                "user": user,
                "lang": lang,
                "t": strings(lang),
            },
        )

    @app.get("/api/devices")
    def api_devices(user: str = Depends(auth)):
        return _latest_payload()["devices"]

    @app.get("/api/devices/{name}/history")
    def api_history(name: str, user: str = Depends(auth)):
        return [
            {"ts": ts, "score": score} for ts, score in store.device_history(name)
        ]

    @app.get("/api/audits/latest")
    def api_latest(user: str = Depends(auth)):
        return _latest_payload()

    @app.post("/api/audit/run")
    def api_run_audit(user: str = Depends(auth)):
        reports, skipped = run_audits(inventory_path, data_dir, rules_dir, None)
        overall = (
            round(sum(r.score for r in reports) / len(reports), 1) if reports else 0.0
        )
        run_id = store.record_audit(reports, overall)
        return {"run_id": run_id, "overall_score": overall, "skipped": skipped}

    @app.get("/api/inventory")
    def api_inventory(user: str = Depends(auth)):
        try:
            devices = load_inventory(inventory_path)
        except Exception:
            return []
        return [{"name": d.name, "vendor": str(d.vendor), "group": d.group} for d in devices]

    return app
