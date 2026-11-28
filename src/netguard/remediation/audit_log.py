"""Append-only audit trail: who changed what, when, and how it ended."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

LOG_NAME = "audit_log.jsonl"


def log_change(data_dir: str | Path, entry: dict[str, Any]) -> None:
    """Append one change record. Never loses history, never rotates away."""
    record = {"ts": datetime.now(UTC).isoformat(timespec="seconds"), **entry}
    path = Path(data_dir) / LOG_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def read_log(data_dir: str | Path) -> list[dict[str, Any]]:
    """All change records, oldest first."""
    path = Path(data_dir) / LOG_NAME
    if not path.is_file():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]
