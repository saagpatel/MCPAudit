"""Paths that may not be looked at, or are no usable path: the same answer on every Python version.

``Path.exists()`` and ``Path.is_file()`` raise for them up to Python 3.13 and say False from 3.14 on.
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from click.testing import CliRunner, Result

from mcp_audit import cli, watcher
from mcp_audit.connector import ServerConnector
from mcp_audit.integrity import resolve_artifact_paths
from mcp_audit.models import ServerAudit, ServerConfig, ToolInfo
from tests.conftest import make_server_config

pytestmark = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root may open every folder"
)


@pytest.fixture
def locked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A made-up home whose ~/.cursor may not be opened, with one server in ~/.claude.json."""

    async def connect(self: ServerConnector, server: ServerConfig, **_: object) -> ServerAudit:
        return ServerAudit(server=server, connection_status="connected", tools=[ToolInfo(name="t")])

    monkeypatch.setattr(ServerConnector, "connect", connect)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    folder = tmp_path / ".cursor"
    folder.mkdir()
    folder.chmod(0)
    try:
        yield folder
    finally:
        folder.chmod(0o700)


def _config(home: Path, command: str = "/usr/bin/true", args: list[str] | None = None) -> None:
    server = {"command": command, "args": args or []}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"a": server}}))


def _run(*args: str) -> Result:
    return CliRunner().invoke(cli.main, list(args))


def test_pin_names_the_config_it_could_not_read(locked: Path) -> None:
    _config(locked.parent)
    pins = str(locked.parent / "pins.yaml")
    for action in ([], ["--server", "a"], ["--refresh", "a"], ["--refresh", "a", "--json"]):
        result = _run("pin", *action, "--pin-file", pins)
        assert result.exit_code == 0, result.output
        assert str(locked / "mcp.json") in result.stderr and "PermissionError" in result.stderr
        if "--json" in action:
            json.loads(result.stdout)
    assert "Pinned 1 tool(s) for 'a'" in _run("pin", "--pin-file", pins).stdout


def test_discover_names_it(locked: Path) -> None:
    _config(locked.parent)
    result = _run("discover")
    assert result.exit_code == 0 and "PermissionError" in result.output


def test_watch_starts_on_the_configs_it_can_open(locked: Path) -> None:
    _config(locked.parent)
    paths = watcher._get_watch_paths(None, locked / "extra.json")
    assert paths == [locked.parent / ".claude.json"]
    watchfiles = pytest.importorskip("watchfiles")
    stop = threading.Event()
    stop.set()
    # The real watcher raises for a path it cannot open.
    assert list(watchfiles.watch(*paths, stop_event=stop, rust_timeout=50)) == []
    with pytest.raises((FileNotFoundError, PermissionError)):
        list(watchfiles.watch(locked / "mcp.json", stop_event=stop, rust_timeout=50))


def test_a_server_command_in_a_locked_folder_does_not_stop_the_others(locked: Path) -> None:
    _config(locked.parent, command=str(locked / "server"))
    for command in ("discover", "check"):
        result = _run(command)
        assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
        assert "Permission denied" not in result.output


@pytest.mark.parametrize("text", ["x" * 1500, "a\0b", "~no-such-user-here/x", "{}" * 3000])
def test_a_launch_text_that_is_no_path_is_no_artifact(text: str) -> None:
    server = make_server_config(command="no-such-command-here", args=[text])
    assert resolve_artifact_paths(server) == []


@pytest.mark.parametrize(
    "action",
    [
        ["--status"],
        ["--status", "--json"],
        ["--stale"],
        ["--stale", "--json"],
        ["--clear-stale"],
        ["--clear-stale", "--json"],
        ["--clear-stale", "--apply"],
    ],
)
def test_an_unreadable_pin_file_does_not_look_empty(locked: Path, action: list[str]) -> None:
    result = _run("pin", "--status", "--pin-file", str(locked / "pins.yaml"))
    assert result.exit_code == 1 and result.stdout == ""
    assert "pins.yaml could not be read: PermissionError" in result.stderr
    locked.chmod(0o700)
    damaged = locked.parent / "damaged.yaml"
    damaged.write_text("servers: [")
    result = _run("pin", *action, "--pin-file", str(damaged))
    assert result.exit_code == 1 and result.stdout == "" and "damaged.yaml could not be read" in result.stderr
    assert _run("pin", *action, "--pin-file", str(locked.parent / "none-yet.yaml")).exit_code == 0


@pytest.mark.parametrize("action", [[], ["--clear", "a"], ["--status"], ["--clear-stale", "--apply"]])
def test_a_damaged_pin_file_does_not_show_its_text(locked: Path, action: list[str]) -> None:
    locked.chmod(0o700)
    _config(locked.parent)
    damaged = locked.parent / "damaged.yaml"
    damaged.write_text("servers:\n  a: {token: made-up-secret-value\n")
    result = _run("pin", *action, "--pin-file", str(damaged))
    assert result.exit_code == 1 and "made-up-secret-value" not in result.output
    assert "damaged.yaml" in result.stderr and "line" in result.stderr
    assert "made-up-secret-value" in damaged.read_text()


@pytest.mark.parametrize("action", [[], ["--refresh", "a"]])
def test_a_missing_extra_config_gives_a_message(locked: Path, action: list[str]) -> None:
    result = _run("pin", *action, "--config", "nope.json", "--pin-file", str(locked.parent / "pins.yaml"))
    assert result.exit_code == 1 and "Config file not found: nope.json" in result.stderr
