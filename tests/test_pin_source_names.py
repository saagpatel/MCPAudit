"""`pin --stale` and `--clear-stale` know the servers that Codex lists, and stop when it cannot be read."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli
from mcp_audit.models import ToolInfo
from mcp_audit.pinning import PinStore


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex"))
    monkeypatch.setattr("mcp_audit.discovery.codex.SYSTEM_FOLDER", tmp_path / "etc")
    monkeypatch.chdir(tmp_path)
    for name in ("kept", "only-in-codex", "gone"):
        PinStore(path=tmp_path / "pins.yaml").pin_server(name, [ToolInfo(name="t")])
    (tmp_path / ".claude.json").write_text(json.dumps({"mcpServers": {"kept": {"command": "x"}}}))
    (tmp_path / "codex").mkdir()
    (tmp_path / "codex" / "config.toml").write_text('[mcp_servers.only-in-codex]\ncommand = "x"\n')
    return tmp_path


def _pin(home: Path, *args: str) -> tuple[int, str]:
    result = CliRunner().invoke(cli.main, ["pin", *args, "--pin-file", str(home / "pins.yaml")])
    return result.exit_code, " ".join((result.stdout + result.stderr).split())


def test_a_name_that_only_codex_lists_is_not_stale(home: Path) -> None:
    code, out = _pin(home, "--clear-stale", "--apply")
    assert code == 0 and "'gone'" in out and "only-in-codex" not in out
    assert sorted(PinStore(path=home / "pins.yaml").pinned_servers()) == ["kept", "only-in-codex"]


@pytest.mark.parametrize("how", ["broken file", "project file"])
def test_nothing_is_deleted_while_codex_cannot_be_read_in_full(home: Path, how: str) -> None:
    if how == "broken file":
        (home / "codex" / "config.toml").write_text("[broken")
    else:
        (home / ".codex").mkdir()
        (home / ".codex" / "config.toml").write_text("[mcp_servers.x]\ncommand = 'x'\n")
        (home / ".git").mkdir()
    for action in ("--stale", "--clear-stale"):
        code, out = _pin(home, action, *(("--apply",) if action == "--clear-stale" else ()))
        assert code == 1 and "No pins were changed" in out
        assert how == "broken file" or "from another folder" in out
    assert len(PinStore(path=home / "pins.yaml").pinned_servers()) == 3


def test_root_markers_are_not_cured_by_another_folder(home: Path) -> None:
    (home / "codex" / "config.toml").write_text('project_root_markers = [".hg"]\n')
    code, out = _pin(home, "--stale")
    assert code == 1 and "remove that setting" in out and "another folder" not in out
