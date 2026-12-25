"""Paths that may not be looked at, or are no usable path: the same answer on every Python version.

``Path.exists()`` and ``Path.is_file()`` raise for them up to Python 3.13 and say False from 3.14 on.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from types import SimpleNamespace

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


@pytest.mark.parametrize("folder_locked", [False, True])
def test_watch_leaves_out_a_file_that_may_not_be_read_but_protects_it(
    locked: Path, monkeypatch: pytest.MonkeyPatch, folder_locked: bool
) -> None:
    home = locked.parent
    _config(home)
    locked.chmod(0o700)
    secret = locked / "mcp.json"
    secret.write_text('{"mcpServers": {}}')
    secret.chmod(0)
    linked = home / "linked.json"
    linked.hardlink_to(secret)
    locked.chmod(0 if folder_locked else 0o700)
    watched: list[str] = []

    async def awatch(*paths: str) -> AsyncIterator[object]:
        watched.extend(paths)
        for path in paths[:0]:
            yield path

    monkeypatch.setitem(sys.modules, "watchfiles", SimpleNamespace(awatch=awatch))
    result = _run("watch", "--json", str(home / "out.json"))
    assert result.exit_code == 0 and watched == [str(home / ".claude.json")], result.output
    assert (home / "out.json").exists()
    for output in (secret, linked):
        assert _run("watch", "--json", str(output)).exit_code == 2


def test_a_server_command_in_a_locked_folder_does_not_stop_the_others(locked: Path) -> None:
    _config(locked.parent, command=str(locked / "server"))
    for command in ("discover", "check"):
        result = _run(command)
        assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
        assert "Permission denied" not in result.output


def test_a_command_that_is_no_path_does_not_stop_the_others(locked: Path) -> None:
    servers = {"bad": {"command": "~no\0one/x"}, "good": {"command": "/no/such/program"}}
    (locked.parent / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    result = _run("check", "--json")
    findings = json.loads(result.stdout)["config_health_findings"]
    assert {"bad", "good"} <= {f["server_name"] for f in findings if "binary" in f["finding_type"]}, findings


@pytest.mark.parametrize("text", ["x" * 1500, "a\0b", "~no-such-user-here/x", "{}" * 3000])
def test_a_launch_text_that_is_no_path_is_no_artifact(text: str) -> None:
    server = make_server_config(command="no-such-command-here", args=[text])
    assert resolve_artifact_paths(server) == []


@pytest.mark.parametrize("action", [[], ["--refresh", "a"], ["--stale"]])
def test_an_unusable_extra_config_gives_a_clean_message(locked: Path, action: list[str]) -> None:
    pins = str(locked.parent / "pins.yaml")
    result = _run("pin", *action, "--config", "\x1b[31mtoken=made-up-value", "--pin-file", pins)
    assert result.exit_code == 1 and "Config file not found" in result.stderr
    assert "\x1b" not in result.stderr and "made-up-value" not in result.stderr
    result = _run("pin", *action, "--config", str(locked / "x.json"), "--pin-file", pins)
    assert result.exit_code == 1 and "Failed to read" in result.stderr and "Permission" in result.stderr
