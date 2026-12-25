"""A client config that cannot be read is reported, never taken for one that is not there."""

from __future__ import annotations

import itertools
import json
import os
from pathlib import Path

import json5
import pytest
from click.testing import CliRunner
from mcp.server.mcpserver.exceptions import ToolError

from mcp_audit import cli
from mcp_audit.discovery import ConfigParseError, base, discover_all_configs
from mcp_audit.discovery._config import decode_config
from mcp_audit.models import ClientType
from mcp_audit.review_discovery import review_sources
from mcp_audit.server import _build_mcp_server


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".claude.json").write_text('{"mcpServers": {"kept": {"command": "x"}}}')
    return tmp_path


def _discover() -> tuple[list[str], list[ConfigParseError]]:
    errors: list[ConfigParseError] = []
    return [server.name for server in discover_all_configs(None, errors)], errors


def _everywhere(project: Path) -> tuple[list[str], list[tuple[str, ClientType, str]]]:
    """What library discovery reads and reports, after checking that both forms of `check` say the same."""
    names, errors = _discover()
    found = [(error.path, error.client, error.reason) for error in errors]
    for compatible in (True, False):
        sources = review_sources(include_discovered=True, project=project, scan_compatible=compatible)
        assert [(error.path, error.client, error.reason) for error in sources.errors] == found
        assert [server.name for server in sources.servers] == names
    return names, found


@pytest.mark.parametrize(
    ("kind", "said"),
    [
        ("dead link", "it is a link whose target was not found"),
        ("link to itself", "it is a link whose target was not found"),
        ("dead folder link", "a link on its path leads nowhere: "),
        ("folder link to itself", "a link on its path leads nowhere: "),
        ("folder", "config path is not a regular file"),
        ("bytes", "unreadable config file: UnicodeDecodeError"),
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
        said += str(folder)
    else:
        folder.mkdir()
    if kind in ("dead link", "link to itself"):
        config.symlink_to(config if "itself" in kind else home / "unplugged")
    elif kind == "folder":
        config.mkdir()
    elif kind in ("bytes", "locked file", "locked folder"):
        config.write_bytes(b"\xff\xfe{}")
    locked = {"locked file": config, "locked folder": folder}.get(kind)
    if locked:
        locked.chmod(0)
    try:
        assert _everywhere(home) == (["kept"], [(str(config), ClientType.VSCODE, said)])
    finally:
        if locked:
            locked.chmod(0o700)


@pytest.mark.parametrize("place", ["cwd", "home"])
def test_lost_locations_are_reported(home: Path, monkeypatch: pytest.MonkeyPatch, place: str) -> None:
    error = FileNotFoundError if place == "cwd" else RuntimeError
    monkeypatch.setattr(Path, place, lambda: (_ for _ in ()).throw(error()))
    names, found = _everywhere(home)
    assert not names and {said for _, _, said in found} == {f"cannot resolve config paths: {error.__name__}"}
    lost = {ClientType.CLAUDE_CODE, ClientType.VSCODE} if place == "cwd" else set(ClientType)
    assert {client for _, client, _ in found} == lost and len(found) == len(lost)
    (home / "p" / ".cursor").mkdir(parents=True)
    (home / "p" / ".cursor" / "mcp.json").write_text('{"mcpServers": {"near": {"command": "x"}}}')
    sources = review_sources(include_discovered=True, project=home / "p")
    assert [(server.name, server.scope) for server in sources.servers] == [("near", "project")]


@pytest.mark.parametrize("form", [[], ["--scan-compatible-sources"]])
def test_check_goes_on_in_a_deleted_folder(
    home: Path, monkeypatch: pytest.MonkeyPatch, form: list[str]
) -> None:
    for folder in (".cursor", "deleted"):
        (home / folder).mkdir()
    (home / ".cursor" / "mcp.json").write_text('{"mcpServers": {"near": {"command": "x"}}}')
    monkeypatch.chdir(home / "deleted")
    (home / "deleted").rmdir()
    result = CliRunner().invoke(cli.main, ["check", "--include-discovered", *form, "--json"])
    report = json.loads(result.stdout)
    assert result.exit_code == 0 and [audit["server"]["name"] for audit in report["audits"]] == ["near"]
    said = [finding["summary"] for finding in report["config_health_findings"]]
    assert len(said) == (2 if form else 3) and all("cannot resolve config paths" in text for text in said)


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


@pytest.mark.parametrize("there", ["linked folder", "file instead of a folder"])
def test_a_config_that_is_plainly_missing_is_no_problem(home: Path, there: str) -> None:
    if there == "linked folder":
        (home / "dotfiles").mkdir()
        (home / ".cursor").symlink_to(home / "dotfiles")
    else:
        (home / ".cursor").write_text("")
    assert _discover() == (["kept"], [])
    assert not review_sources(include_discovered=True, scan_compatible=True).errors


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


def test_a_dangling_parent_fails_the_policy_of_a_translated_check(home: Path) -> None:
    (home / ".cursor").symlink_to(home / "unplugged")
    (home / "policy.yaml").write_text("fail_on:\n  config_health: low\n")
    args = ["check", "--include-discovered", "--scan-compatible-sources", "--policy", "policy.yaml", "--json"]
    result = CliRunner().invoke(cli.main, args)
    (finding,) = json.loads(result.stdout)["config_health_findings"]
    assert result.exit_code == 2 and finding["finding_type"] == "config_parse_failure"
    shown = CliRunner().invoke(cli.main, ["discover"])
    assert shown.exit_code == 0 and "leads nowhere" in " ".join(shown.output.split())


@pytest.mark.parametrize("text", ["// none\n/* still none */\n", '{"mcpServers": null}', '{"servers": null}'])
async def test_a_config_that_says_no_servers_is_no_problem_anywhere(home: Path, text: str) -> None:
    for folder in (".cursor", ".vscode") if "null" not in text else (".vscode",):
        (home / folder).mkdir()
        (home / folder / "mcp.json").write_text(text)
    assert _everywhere(home) == (["kept"], [])
    await _build_mcp_server().call_tool("check_server", {"name": "kept"})


async def test_the_serve_tools_name_what_was_left_out(home: Path) -> None:
    (home / ".cursor").symlink_to(home / "unplugged")
    text = '{"mcpServers": 1, "mcpServers": {"kept": {"command": "x"}, "odd": {"type": "websocket"}}}'
    (home / ".claude.json").write_text(text)
    app = _build_mcp_server()
    with pytest.raises(ToolError) as refused:
        await app.call_tool("check_server", {"name": "kept"})
    assert str(home / ".cursor" / "mcp.json") in str(refused.value) and "leads nowhere" in str(refused.value)
    result = await app.call_tool("list_discovered_servers", {})
    warnings = result.structured_content["warnings"]
    assert {w["code"] for w in warnings} == {"config_not_audited"} and len(warnings) == 3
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
