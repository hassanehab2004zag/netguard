""".env loading rules."""

from netguard.settings import load_dotenv


def test_missing_file(tmp_path) -> None:
    assert load_dotenv(tmp_path / "nope.env") == 0


def test_parses_and_respects_existing_env(monkeypatch, tmp_path) -> None:
    env = tmp_path / ".env"
    env.write_text(
        '# comment\nNEW_KEY=hello\nQUOTED="with spaces"\nEXISTING=from_file\nEMPTY\n',
        encoding="utf-8",
    )
    monkeypatch.delenv("NEW_KEY", raising=False)
    monkeypatch.delenv("QUOTED", raising=False)
    monkeypatch.setenv("EXISTING", "from_env")
    import os

    assert load_dotenv(env) == 2
    assert os.environ["NEW_KEY"] == "hello"
    assert os.environ["QUOTED"] == "with spaces"
    assert os.environ["EXISTING"] == "from_env"  # environment wins
