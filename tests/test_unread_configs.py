"""A client config that cannot be read is reported, never taken for one that is not there."""

from __future__ import annotations

import itertools
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import json5
import pytest
from click.testing import CliRunner
from mcp.server.mcpserver.exceptions import ToolError

from mcp_audit import cli
from mcp_audit.discovery import _DISCOVERERS, ConfigParseError, base, discover_all_configs
from mcp_audit.discovery._config import decode_config
from mcp_audit.discovery.cursor import CursorDiscoverer
from mcp_audit.models import ClientType
from mcp_audit.review_discovery import review_sources
from mcp_audit.server import _build_mcp_server
from mcp_audit.watcher import _get_watch_paths


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".claude.json").write_text('{"mcpServers": {"kept": {"command": "x"}}}')
    return tmp_path


def _discover() -> tuple[list[str], list[ConfigParseError]]:
    errors: list[ConfigParseError] = []
    return [server.name for server in discover_all_configs(None, errors)], errors


def _everywhere() -> tuple[list[str], list[tuple[str, ClientType, str]]]:
    """What library discovery reads and reports, after checking that both forms of `check` say the same."""
    names, errors = _discover()
    found = [(error.path, error.client, error.reason) for error in errors]
    for compatible in (True, False):
        sources = review_sources(include_discovered=True, scan_compatible=compatible)
        assert [(error.path, error.client, error.reason) for error in sources.errors] == found
        assert [server.name for server in sources.servers] == names
        assert len(sources.warnings) == sum("link" in reason for *_, reason in found)
    return names, found


@pytest.mark.parametrize(
    ("kind", "said"),
    [
        ("dead link", "it is a link whose target was not found"),
        ("link to itself", "it is a link whose target was not found"),
        ("dead folder link", "a link on its path leads nowhere: {}"),
        ("folder link to itself", "a link on its path leads nowhere: {}"),
        ("file as folder", "there is no folder at {}"),
        ("folder", "config path is not a regular file"),
        ("bytes", "unreadable config file: UnicodeDecodeError"),
        ("old line ends", "invalid JSON: ValueError in line 2"),
        ("locked file", "unreadable config file: PermissionError"),
        ("locked folder", "unreadable config file: PermissionError"),
    ],
)
def test_an_unread_config_is_reported_once_and_everywhere_alike(home: Path, kind: str, said: str) -> None:
    # The home folder is the working directory too, so VS Code's file is a candidate twice.
    folder = home / ".vscode"
    config = folder / "mcp.json"
    if kind.startswith("locked") and os.geteuid() == 0:
        pytest.skip("root may open everything")
    if "folder link" in kind:
        folder.symlink_to(folder if "itself" in kind else home / "unplugged")
    elif kind == "file as folder":
        folder.touch()
    else:
        folder.mkdir()
    if kind in ("dead link", "link to itself"):
        config.symlink_to(config if "itself" in kind else home / "unplugged")
    elif kind == "folder":
        config.mkdir()
    elif "link" not in kind and folder.is_dir():
        config.write_bytes(b"{\r!" if kind == "old line ends" else b"\xff\xfe{}")
    if kind.startswith("locked"):
        (folder if "folder" in kind else config).chmod(0)
    found = _everywhere()
    if folder.is_dir():
        folder.chmod(0o700)
    assert found == (["kept"], [(str(config), ClientType.VSCODE, said.format(folder))])


@pytest.mark.parametrize("place", ["cwd", "home"])
def test_discover_reports_lost_places(home: Path, monkeypatch: pytest.MonkeyPatch, place: str) -> None:
    error = FileNotFoundError if place == "cwd" else RuntimeError
    monkeypatch.setattr(Path, place, lambda: (_ for _ in ()).throw(error()))
    names, errors = _discover()
    assert not names and {e.reason for e in errors} == {f"cannot resolve config paths: {error.__name__}"}
    lost = [ClientType.CLAUDE_CODE, ClientType.VSCODE] if place == "cwd" else list(ClientType)
    assert sorted(e.client for e in errors) == sorted(lost)
    assert len(review_sources(home / ".claude.json", project=home).servers) == 1


LOSE = {
    "home": "import os, pwd; os.environ.pop('HOME'); pwd.getpwuid = {}.__getitem__",
    "home, empty": "import os; os.environ['HOME'] = ''",
    "home, relative": "import os; os.environ['HOME'] = '.'",
    "working": "import os; os.mkdir('gone'); os.chdir('gone'); os.rmdir(os.getcwd())",
}
FORMS = "check|check --include-discovered --scan-compatible-sources|checkup|inspect|watch".split("|")


@pytest.mark.parametrize("place", LOSE)
@pytest.mark.parametrize("command", FORMS)
def test_nothing_is_read_or_written_without_both_places(home: Path, place: str, command: str) -> None:
    config = home / ".claude.json"
    before = config.read_bytes()
    code = LOSE[place] + "\nfrom mcp_audit.cli import main; main()"
    option = "--json" if command == "watch" else "--output-json"
    args = [sys.executable, "-c", code, *command.split(), option, str(config)]
    result = subprocess.run(args, cwd=home, capture_output=True, text=True)
    assert result.returncode == 1 and result.stderr.startswith(f"Error: The {place.split(',')[0]} directory")
    assert result.stderr.count("\n") == 1 and not result.stdout and config.read_bytes() == before
    args[2:] = [code, "skills", "scan", "--help"]
    assert subprocess.run(args, cwd=home, capture_output=True).returncode == 0


@pytest.mark.parametrize("project", ["cwd", "home", "option", "option from home", "option linked to home"])
def test_every_file_that_4_0_0_read_or_protected_still_is(
    home: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch, project: str
) -> None:
    folder, linked = (
        home if project == "home" else tmp_path_factory.mktemp("p") / "project",
        "linked" in project,
    )
    if linked:
        folder.symlink_to(home)
    folder.mkdir(exist_ok=True)
    if project != "option from home":
        monkeypatch.chdir(tmp_path_factory.mktemp("elsewhere") if "option" in project else folder)
    users = [path for client in _DISCOVERERS.values() for path in client().config_paths()]
    users = [path for path in users if path.is_relative_to(home) and path.name != ".mcp.json"]
    ours = [folder / name for name in (".mcp.json", ".vscode/mcp.json", ".cursor/mcp.json")]
    files = list(dict.fromkeys(path.resolve() for path in [*ours, *users]))
    for number, path in enumerate(files):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"mcpServers": {f"s{number}": {"command": "x"}}}))
    option = ["--project", str(folder)] if "option" in project else []
    selected = folder if option else None
    names = {server.name for server in review_sources(None, True, selected).servers}
    # What is only reached through a link is protected, but not read.
    assert names == {f"s{number}" for number in range(int(linked), len(files))}
    for path in files:
        before = path.read_bytes()
        args = ["check", "--include-discovered", *option, "--output-json", str(path)]
        assert CliRunner().invoke(cli.main, args).exit_code == 2 and path.read_bytes() == before
    if not option:
        assert {path.resolve() for path in _get_watch_paths()} >= {*files} - {ours[2].resolve()}
    (home / ".vscode" / "mcp.json").write_text("{broken")
    broken = {error.path for error in review_sources(None, True, selected).errors}
    assert str(home / ".vscode" / "mcp.json") in broken


@pytest.mark.parametrize("linked", ["file", "folder"])
def test_a_late_target_was_not_read(home: Path, monkeypatch: pytest.MonkeyPatch, linked: str) -> None:
    disk, link, present = home / "disk", home / ".cursor", base.present
    if linked == "file":
        link.mkdir()
        link /= "mcp.json"
    link.symlink_to(disk / "mcp.json" if linked == "file" else disk)

    def look(path: Path) -> bool:
        found = present(path)
        if ".cursor" in path.parts:
            disk.mkdir(exist_ok=True)
            (disk / "mcp.json").write_text('{"mcpServers": {"late": {"command": "x"}}}')
        return found

    monkeypatch.setattr(base, "present", look)
    names, (error,) = _discover()
    assert names == ["kept"] and error.path == str(home / ".cursor" / "mcp.json")


def test_a_config_that_is_plainly_missing_is_no_problem(home: Path) -> None:
    (home / "dotfiles").mkdir()
    (home / ".cursor").symlink_to(home / "dotfiles")
    assert _everywhere() == (["kept"], [])


def test_no_servers_is_never_said_of_a_text_in_which_the_parser_reads_one(home: Path) -> None:
    server = '{"mcpServers": {"s": {"command": "x", "url": "// no comment /*",},},}'
    comments = "|// a|// a /* b|/* a */|/* a // b */|/* a|/* /* a */ */|/* a */ */|/|#".split("|")
    ends = ["\n", "\r", "\r\n", "\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\u00a0", "", "\ufeff"]
    seen = set()
    for start, one, end, two, body in itertools.product(ends[-2:], comments, ends, comments, ["", server]):
        text = start + one + end + two + end + body
        try:
            read = bool(json5.loads(text.lstrip("\ufeff"))["mcpServers"])
        except ValueError:
            read = None
        for client, name in ((ClientType.CURSOR, "mcp.json"), (ClientType.VSCODE, "settings.json")):
            try:
                ours = bool(decode_config(text, name, client, jsonc=True)["mcpServers"])
            except ConfigParseError:
                ours = None
            # Without a server the parser reads nothing, and we may only say so if there is nothing.
            assert ours is read or (read is None and ours is False and (not body or "/" in one + two)), text
            seen.add((read, ours))
    assert seen == {(True, True), (None, None), (None, False)}


def test_a_dead_link_is_in_every_output_of_a_check(home: Path) -> None:
    (home / ".cursor").symlink_to(home / "unplugged")
    (home / "policy.yaml").write_text("fail_on:\n  config_health: low\n")
    args = "check --include-discovered --scan-compatible-sources --policy policy.yaml --json --sarif s.json"
    result = CliRunner().invoke(cli.main, args.split())
    (finding,) = json.loads(result.stdout)["config_health_findings"]
    assert result.exit_code == 2 and finding["finding_type"] == "config_parse_failure"
    *_, found = json.loads((home / "s.json").read_text())["runs"][0]["results"]
    assert found["ruleId"] == "MCP-CH-CONFIG-PARSE-FAILURE" and ".cursor/mcp.json" in str(found["locations"])
    shown = CliRunner().invoke(cli.main, ["discover"])
    assert shown.exit_code == 0 and "leads nowhere" in " ".join(shown.output.split())


@pytest.mark.parametrize("client", [None, ClientType.CURSOR])
def test_a_discoverer_without_a_client_only_logs(home: Path, client: ClientType | None) -> None:
    (home / "link").symlink_to(home / "unplugged")
    paths = Mock(side_effect=[[home / "link"], FileNotFoundError()])
    adapter = type("Other", (CursorDiscoverer,), {"client": client, "config_paths": paths})()
    errors: list[ConfigParseError] = []
    assert adapter.discover(errors) == adapter.discover(errors) == []
    assert len(errors) == (2 if client else 0)


@pytest.mark.parametrize("text", ["// none\n/* still none */\n", '{"mcpServers": null}', '{"servers": null}'])
async def test_a_config_that_says_no_servers_is_no_problem_anywhere(home: Path, text: str) -> None:
    for folder in (".cursor", ".vscode") if "null" not in text else (".vscode",):
        (home / folder).mkdir()
        (home / folder / "mcp.json").write_text(text)
    assert _everywhere() == (["kept"], [])
    await _build_mcp_server().call_tool("check_server", {"name": "kept"})


async def test_the_serve_tools_name_what_was_left_out(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (home / ".cursor").symlink_to(home / "unplugged")
    place = home / "me:made-up-password@host"
    place.mkdir()
    monkeypatch.chdir(place)
    (place / ".mcp.json").write_text("{broken")
    text = '{"mcpServers": 1, "mcpServers": {"kept": {"command": "x"}, "odd": {"type": "websocket"}}}'
    (home / ".claude.json").write_text(text)
    app = _build_mcp_server()
    with pytest.raises(ToolError) as refused:
        await app.call_tool("check_server", {"name": "kept"})
    assert str(home / ".cursor" / "mcp.json") in str(refused.value) and "leads nowhere" in str(refused.value)
    result = await app.call_tool("list_discovered_servers", {})
    warnings = result.structured_content["warnings"]
    assert {w["code"] for w in warnings} == {"config_not_audited"} and len(warnings) == 4
    assert "made-up-password" not in f"{refused.value} {warnings}"
    risky = await app.call_tool("get_high_risk_servers", {})
    found = json.loads((await app.call_tool("get_ssrf_findings", {})).content[0].text)
    for other in (risky.structured_content["warnings"], found["warnings"]):
        assert [w for w in other if w["code"] == "config_not_audited"] == warnings
    (odd,) = [w for w in warnings if w["servers"]]
    assert odd["servers"] == ["odd"] and "Entry 'odd' is left out" in odd["message"]
    assert "duplicate" in str(warnings) and "leads nowhere" in str(warnings)
    assert "Entry 'odd' is left out" in result.content[1].text
    assert [entry["name"] for entry in json.loads(result.structured_content["result"])] == ["kept"]


async def test_a_repeated_key_elsewhere_hides_no_server(home: Path) -> None:
    (home / ".claude.json").write_text('{"a": 1, "a": 2, "mcpServers": {"kept": {"command": "x"}}}')
    app = _build_mcp_server()
    assert not (await app.call_tool("list_discovered_servers", {})).structured_content["warnings"]
    await app.call_tool("check_server", {"name": "kept"})
    for compatible in (True, False):
        sources = review_sources(include_discovered=True, scan_compatible=compatible)
        assert [error.finding_type for error in sources.errors] == ["duplicate_config_key"]
