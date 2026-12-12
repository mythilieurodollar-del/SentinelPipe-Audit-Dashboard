import os
import pytest
import git

from sentinelpipe import config


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Every test gets its own cwd, its own audit DB, and default config."""
    monkeypatch.setenv("SENTINELPIPE_DB", str(tmp_path / "audit.db"))
    monkeypatch.delenv("SENTINELPIPE_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    config.reset_config()
    yield
    config.reset_config()


@pytest.fixture
def repo(tmp_path):
    """A fresh git repository (no commits yet) with a helper to write + stage files."""
    r = git.Repo.init(tmp_path)

    def stage(files: dict):
        for name, content in files.items():
            p = tmp_path / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
            r.git.add(name)
        return r

    r.stage = stage
    return r
