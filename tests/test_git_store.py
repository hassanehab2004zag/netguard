"""Git store: commit on change only, history, and diff."""

from datetime import UTC, datetime, timedelta

import pytest

from netguard.git_store import GitStore, GitStoreError


def test_commit_only_on_change(tmp_path) -> None:
    store = GitStore(tmp_path)
    first = store.save("r1", "hostname r1\n")
    assert first.committed and first.commit_hash
    again = store.save("r1", "hostname r1\n")
    assert not again.committed
    second = store.save("r1", "hostname r1-new\n")
    assert second.committed
    assert len(store.history("r1")) == 2
    assert store.current("r1") == "hostname r1-new\n"


def test_commit_message_has_timestamp_and_stat(tmp_path) -> None:
    store = GitStore(tmp_path)
    store.save("r1", "hostname r1\n")
    commit = next(store.repo.iter_commits())
    assert "backup(r1)" in commit.message
    assert "timestamp:" in commit.message
    assert "1 file changed" in commit.message


def test_diff_since(tmp_path) -> None:
    store = GitStore(tmp_path)
    store.save("r1", "line one\n")
    moment = datetime.now(UTC)
    store.save("r1", "line one\nline two\n")
    diff_all = store.diff_since("r1")
    assert "+line two" in diff_all
    diff_recent = store.diff_since("r1", since=moment + timedelta(minutes=1))
    assert diff_recent == "" or "+line two" not in diff_recent


def test_unknown_device_raises(tmp_path) -> None:
    store = GitStore(tmp_path)
    with pytest.raises(GitStoreError):
        store.diff_since("ghost")
    assert store.current("ghost") is None
