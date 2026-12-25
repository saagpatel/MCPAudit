"""``watch`` and the report options: no report over a config, and one clear line instead of a traceback."""

from __future__ import annotations

import json
import os
import shutil
import sys
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anyio
import click
import pytest
from click.testing import CliRunner, Result

from mcp_audit import check_cli, engine, watcher
from mcp_audit.artifact_paths import validate_artifact_paths
from mcp_audit.cli import main
from mcp_audit.confighealth import _missing_local_binary
from mcp_audit.redaction import one_line
from tests.conftest import make_server_config

EMPTY = '{"mcpServers": {}}'
ONE = '{"mcpServers": {"a": {"command": "/usr/bin/true"}}}'
SECRET_URL = "https://user:made-up-password@host.example.test/x"
not_root = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root may open every folder"
)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(home)
    return home


def _watch(monkeypatch: pytest.MonkeyPatch, events: list[Callable[[], object]], *args: str) -> Result:
    """Run ``watch`` without connecting; each event happens while it waits for a change."""

    async def awatch(*paths: str, **_: object) -> AsyncIterator[object]:
        while events:
            events.pop(0)()
            yield set()

    monkeypatch.setitem(sys.modules, "watchfiles", SimpleNamespace(awatch=awatch))
    return CliRunner().invoke(main, ["watch", "--skip-connect", *args])


def _text(result: Result) -> str:
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    return " ".join(result.output.split())


def test_a_report_never_becomes_the_target_of_a_config_that_went_away(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scan reads the linked config, and its target is gone before the report is written."""
    target, extra = home / "target.json", home / "extra.json"
    extra.symlink_to(home / "first.json")
    (home / "first.json").write_text(EMPTY)
    target.write_text(EMPTY)
    real = engine.run_scan

    async def scan(*args: Any, **kwargs: Any) -> Any:
        extra.unlink()
        extra.symlink_to(target)
        report = await real(*args, **kwargs)
        target.unlink()
        return report

    monkeypatch.setattr(engine, "run_scan", scan)
    result = _watch(monkeypatch, [], "--config", str(extra), "--json", str(target))
    assert result.exit_code == 2 and "aliases an input file" in _text(result)
    assert not target.exists()


@pytest.mark.parametrize("linked", ["file", "folder"])
def test_watch_does_not_create_the_missing_target_of_a_client_config(
    home: Path, monkeypatch: pytest.MonkeyPatch, linked: str
) -> None:
    (home / ".claude.json").write_text(EMPTY)
    out = home / "elsewhere" / "mcp.json"
    if linked == "file":
        (home / ".cursor").mkdir()
        (home / ".cursor" / "mcp.json").symlink_to(out)
    else:
        (home / ".cursor").symlink_to(out.parent)
    result = _watch(monkeypatch, [], "--sarif", str(out))
    assert result.exit_code == 2 and "aliases an input file" in _text(result)
    assert not out.exists()


def test_another_spelling_of_the_same_file_is_refused(tmp_path: Path) -> None:
    config = tmp_path / "Folder" / "caf\u00e9.json"
    config.parent.mkdir()
    config.write_text(EMPTY)
    other = config.parent / "CAFE\u0301.json"
    if not other.exists():
        pytest.skip("this file system tells the two names apart")
    for remove in (False, True):
        if remove:
            config.unlink()
        with pytest.raises(click.BadParameter, match="aliases an input file"):
            validate_artifact_paths([("--json", other)], [config])
    validate_artifact_paths([("--json", config.parent / "report.json")], [config])


def test_check_looks_again_right_before_it_writes(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config, out = home / "mcp.json", home / "out.json"
    config.write_text(ONE)
    real = engine.run_scan

    async def scan(*args: Any, **kwargs: Any) -> Any:
        out.hardlink_to(config)
        return await real(*args, **kwargs)

    monkeypatch.setattr(check_cli, "run_scan", scan)
    result = CliRunner().invoke(main, ["check", "--config", str(config), "--output-json", str(out)])
    assert result.exit_code == 2 and "aliases an input file" in _text(result)
    assert "Scanned: yes" in result.output and config.read_text() == ONE


@pytest.mark.parametrize("kind", ["loop", "below a file"])
def test_a_client_folder_that_leads_nowhere_does_not_stop_reports(home: Path, kind: str) -> None:
    (home / "plain").write_text("")
    (home / ".cursor").symlink_to(home / (".cursor" if kind == "loop" else "plain/sub"))
    out = home / "out.json"
    validate_artifact_paths([("--json", out)], [home / ".cursor" / "mcp.json"])


@not_root
def test_no_report_while_a_client_folder_may_not_be_opened(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its config can be a link to any file, also to the one the report would replace."""
    (home / ".claude.json").write_text(EMPTY)
    locked, out = home / ".cursor", home / "out.json"
    locked.mkdir()
    locked.chmod(0)
    try:
        result = _watch(monkeypatch, [], "--json", str(out))
    finally:
        locked.chmod(0o700)
    assert result.exit_code == 2 and "PermissionError at" in _text(result)
    assert not out.exists()


def test_watch_goes_on_while_the_named_config_cannot_be_used(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    extra, out = home / "extra.json", home / "out.json"
    extra.write_text(EMPTY)

    def servers() -> int:
        return len(json.loads(out.read_text())["audits"])

    before: list[int] = []

    def repair() -> None:
        before.append(servers())
        extra.write_text(ONE)

    events: list[Callable[[], object]] = [extra.unlink, lambda: extra.write_text("{"), repair]
    result = _watch(monkeypatch, events, "--config", str(extra), "--json", str(out))
    text = _text(result)
    assert result.exit_code == 0 and text.count("still watching") == 2, text
    assert "Config file not found" in text and "invalid JSON" in text
    assert before == [0] and servers() == 1


def test_watch_goes_on_when_a_report_cannot_be_written(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    extra, out = home / "extra.json", home / "reports" / "out.json"
    extra.write_text(EMPTY)

    def block() -> None:
        shutil.rmtree(out.parent)
        out.parent.write_text("")
        extra.write_text(ONE)

    result = _watch(monkeypatch, [block], "--config", str(extra), "--json", str(out))
    assert result.exit_code == 0 and "Cannot write --json" in _text(result)
    result = _watch(monkeypatch, [], "--config", str(extra), "--json", str(out))
    assert result.exit_code == 1 and "Cannot write --json" in _text(result)


@pytest.mark.parametrize("command", ["watch", "check", "inspect"])
@pytest.mark.parametrize(
    "argument",
    [
        SECRET_URL,
        "https://user:other/made-up-password@host.example.test/x",
        "user:made-up-password@host.example.test/x",
        "//user:made-up-password@host.example.test/x",
        "https:user:made-up-password@host.example.test/x",
    ],
)
def test_a_config_argument_that_is_no_file_gives_a_line_without_its_password(
    home: Path, monkeypatch: pytest.MonkeyPatch, command: str, argument: str
) -> None:
    if command == "watch":
        result = _watch(monkeypatch, [], "--config", argument)
    else:
        result = CliRunner().invoke(main, [command, "--config", argument])
    text = _text(result)
    assert result.exit_code == 1 and "Config file not found" in text
    assert "made-up-password" not in text and "host.example.test" in text


def test_a_change_line_never_shows_the_login_in_a_project_address(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, server = home / ".claude.json", {"mcpServers": {"same": {"command": "/usr/bin/true"}}}
    first = "https://user:made-up-password@host.example.test/x1"

    def add() -> None:
        config.write_text(json.dumps({"projects": {first: server, first[:-1] + "2": server}}))

    config.write_text(json.dumps({"projects": {first: server}}))
    text = _text(_watch(monkeypatch, [add]))
    line = text[text.index("+ claude_code") : text.index("(new server)")]
    assert "made-up-password" not in line and "~1" not in line
    assert "host.example.test/x2" in line and line.endswith("mcpServers ")


def test_each_report_is_written_on_its_own(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    extra, sarif = home / "extra.json", home / "out.sarif"
    extra.write_text(ONE)
    (home / "plain").write_text("")
    args = ["--config", str(extra), "--json", str(home / "plain" / "out.json"), "--sarif"]
    result = _watch(monkeypatch, [], *args, str(sarif))
    assert result.exit_code == 1 and "Cannot write --json" in _text(result)
    assert json.loads(sarif.read_text())["version"] == "2.1.0"
    text = _text(_watch(monkeypatch, [], *args, str(home / "plain" / "out.sarif")))
    assert "Cannot write --json" in text and "Cannot write --sarif" in text


@pytest.mark.parametrize("protected", ["pin file", "override file"])
def test_watch_protects_the_pin_and_the_override_file(
    home: Path, monkeypatch: pytest.MonkeyPatch, protected: str
) -> None:
    (home / ".claude.json").write_text(EMPTY)
    file = home / "protected.yaml"
    file.write_text("{}")
    args = ["--json", str(file)]
    if protected == "pin file":
        monkeypatch.setattr("mcp_audit.pinning.DEFAULT_PIN_PATH", file)
    else:
        args += ["--override-config", str(file)]
    result = _watch(monkeypatch, [], *args)
    assert result.exit_code == 2 and "aliases an input file" in _text(result)
    assert file.read_text() == "{}"


def test_a_server_name_with_half_a_character_does_not_end_watch(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    extra = home / "extra.json"
    extra.write_text(EMPTY)
    odd = json.dumps({"mcpServers": {"a\ud800b": {"command": "sh", "args": ["-c", "x"]}}})
    result = _watch(
        monkeypatch, [lambda: extra.write_text(odd)], "--config", str(extra), "--sarif", "out.sarif"
    )
    assert result.exit_code == 0 and "a\\ud800b (new server)" in _text(result)


@pytest.mark.parametrize("command", ["watch", "check"])
def test_a_deeply_nested_override_file_gives_one_line(
    home: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    (home / "mcp.json").write_text(EMPTY)
    (home / "deep.yaml").write_text("[" * 5000)
    args = ["--config", "mcp.json", "--override-config", "deep.yaml"]
    if command == "watch":
        result = _watch(monkeypatch, [], *args)
    else:
        result = CliRunner().invoke(main, ["check", *args])
    assert result.exit_code == 1 and "RecursionError" in _text(result)


def test_check_protects_the_place_of_a_client_config_that_is_not_there_yet(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = home / ".cursor" / "mcp.json"
    result = CliRunner().invoke(main, ["check", "--include-discovered", "--output-json", str(out)])
    assert result.exit_code == 2 and "aliases an input file" in _text(result)


def test_check_names_a_failed_and_a_written_file_without_their_logins(home: Path) -> None:
    (home / "mcp.json").write_text(EMPTY)
    (home / "user:made-up-password@host").mkdir()
    out = ["--output-json", "user:made-up-password@host/x", "--html", "user:made-up-password@missing/x"]
    for command in ("check", "inspect"):
        text = _text(CliRunner().invoke(main, [command, "--config", "mcp.json", *out[:2]]))
        assert "Wrote <redacted>@host/x" in text and "made-up-password" not in text
    text = _text(CliRunner().invoke(main, ["check", "--config", "mcp.json", *out]))
    assert "Written: <redacted>@host/x" in text and "No such file or directory: <redacted>@missing/x" in text
    assert "made-up-password" not in text


@pytest.mark.parametrize("flag", ["--html", "--card"])
def test_a_report_that_cannot_be_encoded_leaves_the_old_one(home: Path, flag: str) -> None:
    (home / "mcp.json").write_text(ONE.replace('"a"', r'"a\ud800b"'))
    (home / "old").write_text("old")
    names = ["--names"] if flag == "--card" else []
    result = CliRunner().invoke(main, ["check", "--config", "mcp.json", flag, "old", *names])
    assert result.exit_code == 1 and "surrogates not allowed" in _text(result)
    assert (home / "old").read_text() == "old"


def test_watch_shows_no_login_in_a_server_name_or_a_project_key(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, shell = home / ".claude.json", {"command": "sh", "args": ["-c", "x"]}
    config.write_text(EMPTY)
    key = "user:made-up-password@host/r"
    both = {"mcpServers": {SECRET_URL: shell}, "projects": {key: {"mcpServers": {"a": shell}}}}
    events: list[Callable[[], object]] = [lambda: config.write_text(json.dumps(both))]
    text = _text(_watch(monkeypatch, events, "--verbose", "--json", SECRET_URL))
    assert "(new server)" in text and "JSON report written to" in text and "made-up-password" not in text
    pointers = [a["server"]["config_pointer"] for a in json.loads(Path(SECRET_URL).read_text())["audits"]]
    assert "/projects/<redacted>@host~1r/mcpServers/a" in pointers


@not_root
def test_a_config_in_a_locked_folder_is_not_called_missing(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    locked = home / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        result = _watch(monkeypatch, [], "--config", str(locked / "mcp.json"))
    finally:
        locked.chmod(0o700)
    assert result.exit_code == 1 and "Permission denied" in _text(result)


def test_an_override_config_that_cannot_be_used_gives_one_line(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _watch(monkeypatch, [], "--override-config", str(home))
    assert result.exit_code == 1 and "Cannot use override config" in _text(result)


def test_a_server_command_that_is_no_path_counts_as_missing() -> None:
    assert _missing_local_binary(make_server_config(command="~no-such-user-here/x"))


def test_one_line_keeps_a_plain_path_and_escapes_line_breaks() -> None:
    assert one_line("/a folder/mcp.json") == "/a folder/mcp.json"
    assert one_line("a\nb\x1b") == "a\\nb\\x1b"
    assert "made-up-password" not in one_line(str(Path(SECRET_URL)))


@pytest.mark.anyio
async def test_the_real_watcher_notices_a_config_that_goes_and_comes_back(tmp_path: Path) -> None:
    watchfiles = pytest.importorskip("watchfiles")
    config = tmp_path / "mcp.json"
    config.write_text(EMPTY)

    def look() -> dict[Path, tuple[int, ...]]:
        return watcher._readable([config])

    changes = watcher._changes(watchfiles.awatch, look, look())
    with anyio.fail_after(30):
        config.unlink()
        await anext(changes)
        config.write_text(EMPTY)
        await anext(changes)
        replacement = tmp_path / "new.json"
        replacement.write_text(ONE)
        replacement.replace(config)
        await anext(changes)
    await changes.aclose()  # type: ignore[attr-defined]
