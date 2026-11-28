"""Git-backed config storage: one commit per change, with timestamp and diff."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import git


class GitStoreError(Exception):
    """Raised for missing devices or repository problems."""


@dataclass
class SaveResult:
    """Outcome of saving one device's config."""

    committed: bool
    commit_hash: str | None = None
    diff_stat: str = ""


class GitStore:
    """A local git repo holding one file per device under configs/."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.configs_dir = self.root / "configs"
        self.configs_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.repo = git.Repo(self.root)
        except git.InvalidGitRepositoryError:
            self.repo = git.Repo.init(self.root)
        with self.repo.config_writer() as cfg:
            if not cfg.has_option("user", "name"):
                cfg.set_value("user", "name", "netguard")
            if not cfg.has_option("user", "email"):
                cfg.set_value("user", "email", "netguard@localhost")

    def _rel(self, device: str) -> str:
        return f"configs/{device}.cfg"

    def save(self, device: str, config: str) -> SaveResult:
        """Write the config and commit only if it changed."""
        path = self.root / self._rel(device)
        path.write_text(config, encoding="utf-8")
        rel = self._rel(device)
        self.repo.index.add([rel])
        initial = not self.repo.head.is_valid()
        if not initial and not self.repo.index.diff("HEAD"):
            return SaveResult(committed=False)
        stat = self.repo.git.diff("--cached", "--stat", "--", rel).strip()
        timestamp = datetime.now(UTC).isoformat(timespec="seconds")
        kind = "initial" if initial or device not in self.history_devices() else "update"
        message = f"backup({device}): {kind}\n\n{stat}\ntimestamp: {timestamp}"
        commit = self.repo.index.commit(message)
        return SaveResult(committed=True, commit_hash=commit.hexsha[:10], diff_stat=stat)

    def history_devices(self) -> list[str]:
        """Device names that have at least one stored config."""
        return sorted(p.stem for p in self.configs_dir.glob("*.cfg"))

    def current(self, device: str) -> str | None:
        """Latest stored config for a device, or None."""
        path = self.root / self._rel(device)
        return path.read_text(encoding="utf-8") if path.is_file() else None

    def history(self, device: str, max_count: int = 50) -> list[dict[str, Any]]:
        """Newest-first commit history for one device."""
        commits: list[dict[str, Any]] = []
        if not self.repo.head.is_valid():
            return commits
        for commit in self.repo.iter_commits(paths=self._rel(device), max_count=max_count):
            commits.append(
                {
                    "hash": commit.hexsha[:10],
                    "time": datetime.fromtimestamp(
                        commit.committed_date, tz=UTC
                    ).isoformat(timespec="seconds"),
                    "message": str(commit.message).splitlines()[0],
                }
            )
        return commits

    def diff_since(self, device: str, since: datetime | None = None) -> str:
        """Unified diff of a device's config from `since` (or the beginning) to now."""
        rel = self._rel(device)
        if not self.repo.head.is_valid():
            raise GitStoreError(f"no stored config for device '{device}'")
        commits = list(self.repo.iter_commits(paths=rel))
        if not commits:
            raise GitStoreError(f"no stored config for device '{device}'")
        newest = commits[0]
        base = commits[-1]
        if since is not None:
            if since.tzinfo is None:
                since = since.replace(tzinfo=UTC)
            older = [
                c
                for c in commits
                if datetime.fromtimestamp(c.committed_date, tz=UTC) <= since
            ]
            if older:
                base = older[0]
        if base.hexsha == newest.hexsha:
            return ""
        return str(self.repo.git.diff(base.hexsha, newest.hexsha, "--", rel))
