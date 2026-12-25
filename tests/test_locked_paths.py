"""Paths that may not be looked at, or are no usable path: the same answer on every Python version.

``Path.exists()`` and ``Path.is_file()`` raise for them up to Python 3.13 and say False from 3.14 on.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner, Result

from mcp_audit import cli, engine, watcher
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
def test_watch_goes_on_without_a_config_it_may_not_read(
    locked: Path, monkeypatch: pytest.MonkeyPatch, folder_locked: bool
) -> None:
    home = locked.parent
    _config(home)
    locked.chmod(0o700)
    target = home / "target.json"
    target.write_text('{"mcpServers": {}}')
    if folder_locked:
        (locked / "mcp.json").symlink_to(target)
    else:
        (locked / "mcp.json").write_text("{}")
        (locked / "mcp.json").chmod(0)
    locked.chmod(0 if folder_locked else 0o700)
    watched: list[str] = []

    async def awatch(*paths: str) -> AsyncIterator[object]:
        watched.extend(paths)
        for path in paths[:0]:
            yield path

    monkeypatch.setitem(sys.modules, "watchfiles", SimpleNamespace(awatch=awatch))
    result = _run("watch")
    assert result.exit_code == 0 and watched == [str(home / ".claude.json")], result.output
    # The config in the locked folder can be a link to any file, so no report is written at all.
    out = home / "out.json"
    for command in (["watch", "--json"], ["check", "--output-json"]):
        assert _run(*command, str(out)).exit_code == (2 if folder_locked else 0)
        assert out.exists() is not folder_locked
        assert not folder_locked or _run(*command, str(target)).exit_code == 2
    assert target.read_text() == '{"mcpServers": {}}'


@pytest.mark.parametrize("linked", ["file", "folder"])
def test_watch_does_not_create_the_missing_target_of_a_linked_config(
    locked: Path, monkeypatch: pytest.MonkeyPatch, linked: str
) -> None:
    home = locked.parent
    _config(home)
    locked.chmod(0o700)
    out = home / "missing" / "mcp.json"
    if linked == "file":
        out.parent.mkdir()
        (locked / "mcp.json").symlink_to(out)
    else:
        locked.rename(home / "moved")
        locked.symlink_to(out.parent)
    monkeypatch.setitem(sys.modules, "watchfiles", SimpleNamespace(awatch=None))
    result = _run("watch", "--json", str(out))
    if linked == "folder":
        locked.unlink()
        (home / "moved").rename(locked)
    assert result.exit_code == 2 and "aliases an input file" in " ".join(result.output.split())
    assert not out.exists()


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


def _awatch(monkeypatch: pytest.MonkeyPatch, *events: Callable[[], object]) -> None:
    async def awatch(*paths: str) -> AsyncIterator[object]:
        for event in events:
            yield event()

    monkeypatch.setitem(sys.modules, "watchfiles", SimpleNamespace(awatch=awatch))


@pytest.mark.parametrize(
    "name,reason",
    [
        (".cursor/x.json", "it cannot be read (PermissionError)"),
        ("https://user:made-up-password@host.example.test/x", "file not found"),
    ],
)
def test_watch_stops_when_the_named_config_cannot_be_used(
    locked: Path, monkeypatch: pytest.MonkeyPatch, name: str, reason: str
) -> None:
    _config(locked.parent)
    _awatch(monkeypatch)
    result = _run("watch", "--config", name)
    text = " ".join(result.output.split())
    assert result.exit_code == 1 and reason in text and "made-up-password" not in text


def test_watch_stops_with_a_message_when_the_named_config_goes_away(
    locked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    locked.chmod(0o700)
    extra = locked.parent / "extra.json"
    extra.write_text('{"mcpServers": {}}')
    _awatch(monkeypatch, extra.unlink)
    result = _run("watch", "--config", str(extra))
    assert result.exit_code == 1 and "file not found" in " ".join(result.output.split())
    assert isinstance(result.exception, SystemExit)


def test_a_report_never_replaces_the_target_of_the_named_config(
    locked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    locked.chmod(0o700)
    target, extra = locked.parent / "target.json", locked.parent / "extra.json"
    target.write_text('{"mcpServers": {}}')
    extra.symlink_to(target)
    _awatch(monkeypatch)
    real = engine.run_scan

    async def scan(*args: Any, **kwargs: Any) -> Any:
        report = await real(*args, **kwargs)
        target.unlink()
        return report

    # While it is there, it is refused before the scan; so let the first look pass.
    assert _run("watch", "--config", str(extra), "--json", str(target)).exit_code == 2
    monkeypatch.setattr(engine, "run_scan", scan)
    looks = [True]
    validate = watcher._validate_watch_outputs
    monkeypatch.setattr(
        watcher, "_validate_watch_outputs", lambda *args: None if looks and looks.pop() else validate(*args)
    )
    result = _run("watch", "--config", str(extra), "--json", str(target))
    assert result.exit_code == 2 and not target.exists()


@pytest.mark.parametrize("kind", ["locked", "link"])
def test_watch_says_why_there_is_nothing_to_watch(
    locked: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    if kind == "link":
        locked.chmod(0o700)
        (locked / "mcp.json").symlink_to(locked / "nowhere.json")
    _awatch(monkeypatch)
    result = _run("watch")
    text = "".join(result.output.split())
    assert result.exit_code == 0 and "thatcanbewatched" in text
    assert str(locked / "mcp.json") in text and ("PermissionError" if kind == "locked" else "alink") in text
