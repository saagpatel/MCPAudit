"""A client config that cannot be read is reported, never taken for one that is not there."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli
from mcp_audit.discovery import ConfigParseError, base, discover_all_configs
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


@pytest.mark.parametrize("kind", ["file", "folder", "locked", "cwd"])
def test_a_config_that_cannot_be_looked_at_is_reported(
    home: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    folder, said = home / ".cursor", "leads nowhere"
    if kind == "folder":
        folder.symlink_to(home / "unplugged")
    elif kind == "cwd":
        said = "cannot be resolved: FileNotFoundError"
        monkeypatch.setattr(Path, "cwd", lambda: (_ for _ in ()).throw(FileNotFoundError()))
    else:
        folder.mkdir()
        said = "a link whose target was not found"
        (folder / "mcp.json").symlink_to(home / "unplugged")
    if kind == "locked":
        if os.geteuid() == 0:
            pytest.skip("root may open every folder")
        said = "unreadable config file: PermissionError"
        folder.chmod(0)
    try:
        names, errors = _discover()
        if kind == "locked":
            compatible = review_sources(include_discovered=True, scan_compatible=True)
            assert [e.reason for e in compatible.errors] == [e.reason for e in errors]
    finally:
        if kind == "locked":
            folder.chmod(0o700)
    assert names == ([] if kind == "cwd" else ["kept"]) and errors
    assert all(said in error.reason for error in errors)
    assert {error.client for error in errors} >= {ClientType.VSCODE if kind == "cwd" else ClientType.CURSOR}


@pytest.mark.parametrize("linked", ["file", "folder"])
def test_a_target_that_appears_between_two_looks_was_not_read(
    home: Path, monkeypatch: pytest.MonkeyPatch, linked: str
) -> None:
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


def test_library_and_check_report_the_same_dangling_parent(home: Path) -> None:
    (home / ".cursor").symlink_to(home / "unplugged")
    config = str(home / ".cursor" / "mcp.json")
    found = [(error.path, error.client, error.reason) for error in _discover()[1]]
    assert [entry[:2] for entry in found] == [(config, ClientType.CURSOR)]
    for compatible in (True, False):
        sources = review_sources(include_discovered=True, scan_compatible=compatible)
        assert {(error.path, error.client, error.reason) for error in sources.errors} == set(found)
        assert (config, f"skipped: {found[0][2]}") in sources.paths
    (home / "policy.yaml").write_text("fail_on:\n  config_health: low\n")
    args = ["check", "--include-discovered", "--scan-compatible-sources", "--policy", "policy.yaml", "--json"]
    result = CliRunner().invoke(cli.main, args)
    (finding,) = json.loads(result.stdout)["config_health_findings"]
    assert result.exit_code == 2 and finding["finding_type"] == "config_parse_failure"
    shown = CliRunner().invoke(cli.main, ["discover"])
    assert shown.exit_code == 0 and "leads nowhere" in " ".join(shown.output.split())


def test_one_name_in_two_maps_of_one_file_is_found_twice(home: Path) -> None:
    (home / ".vscode").mkdir()
    maps = {"mcpServers": {"twice": {"command": "one"}}, "servers": {"twice": {"command": "two"}}}
    (home / ".vscode/mcp.json").write_text(json.dumps(maps))
    assert [server.command for server in discover_all_configs([ClientType.VSCODE])] == ["one", "two"]


async def test_the_server_list_names_what_was_left_out(home: Path) -> None:
    (home / ".cursor").symlink_to(home / "unplugged")
    text = '{"mcpServers": {"kept": {"command": "x"}, "odd": {"type": "websocket"}}, "a": 1, "a": 2}'
    (home / ".claude.json").write_text(text)
    result = await _build_mcp_server().call_tool("list_discovered_servers", {})
    warnings = result.structured_content["warnings"]
    assert {w["code"] for w in warnings} == {"config_not_audited"} and len(warnings) == 3
    (odd,) = [w for w in warnings if w["servers"]]
    assert odd["servers"] == ["odd"] and "Entry 'odd' is left out" in odd["message"]
    assert "duplicate" in str(warnings) and "leads nowhere" in str(warnings)
    assert "Entry 'odd' is left out" in result.content[1].text
    assert [entry["name"] for entry in json.loads(result.structured_content["result"])] == ["kept"]
