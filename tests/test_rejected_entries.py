"""Commands that show no configuration findings still say which entries were rejected."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli
from mcp_audit.server import _build_mcp_server
from tests.sources_helpers import CODEX_PROFILE, record_connections

BAD_ENTRY = {"command": "x", "type": "carrier-pigeon"}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.mark.anyio
async def test_serve_tools_and_pin_name_rejected_entries(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    servers = {"good": {"command": "good"}, "bad": BAD_ENTRY}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    app = _build_mcp_server()
    for tool, args in (
        ("check_server", {"name": "good"}),
        ("list_discovered_servers", {}),
        ("get_injection_findings", {}),
    ):
        text = str(await app.call_tool(tool, args))
        assert "config_not_audited" in text and "unsupported transport type" in text, tool
    with pytest.raises(Exception, match="discovery is incomplete"):
        await app.call_tool("check_server", {"name": "bad"})


def test_pin_warns_about_a_rejected_entry(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad = json.dumps(BAD_ENTRY)
    (home / ".claude.json").write_text(f'{{"mcpServers": {{"bad": {{}}, "bad": {bad}}}}}')
    record_connections(monkeypatch)
    result = CliRunner().invoke(cli.main, ["pin"])
    assert "Warning: Entry 'bad':" in result.stderr and "unsupported transport type" in result.stderr
    assert "duplicate object key" in result.stderr


def test_a_rejected_entry_blocks_only_itself(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    servers = {"good": {"command": "good"}, "bad": BAD_ENTRY}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    seen = record_connections(monkeypatch)
    connect = ["check", "--connect", "--server", "claude_code:workstation:"]
    for name in ("good", "bad"):
        CliRunner().invoke(cli.main, [*connect[:-1], connect[-1] + name])
    assert seen == ["claude_code:good"]


def test_discover_refuses_a_client_it_does_not_read(home: Path) -> None:
    result = CliRunner().invoke(cli.main, ["discover", "--client", "codex"])
    assert result.exit_code == 1 and "inspect --client codex" in " ".join(result.output.split())


def test_sarif_names_the_profile(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CODEX_HOME", str(home))
    (home / "deep.config.toml").write_text('[mcp_servers.w]\ncommand = "sh"\nargs = ["-c", "x"]\n')
    sarif = home / "r.sarif"
    CliRunner().invoke(cli.main, ["check", "--sarif", str(sarif), "--sarif-profile", "extended"])
    assert "codex:workstation:w@deep" in sarif.read_text()


@pytest.fixture
def codex(home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = home / "codex-home"
    folder.mkdir()
    (folder / "config.toml").write_text('[mcp_servers.tool]\ncommand = "tool"\n')
    monkeypatch.setenv("CODEX_HOME", str(folder))
    monkeypatch.setattr("mcp_audit.discovery.codex.SYSTEM_FOLDER", home / "etc")
    return folder


def _blocked(monkeypatch: pytest.MonkeyPatch, *args: str) -> bool:
    """True when neither way of connecting starts the Codex server."""
    seen = record_connections(monkeypatch)
    CliRunner().invoke(cli.main, ["check", "--connect-all", "--connect-sources", *args])
    CliRunner().invoke(cli.main, ["check", "--connect", "--server", "codex:workstation:tool", *args])
    assert seen in ([], ["codex:tool"] * 2)
    return not seen


@pytest.mark.parametrize("git", ["real", "empty folder", "nested empty folder", "file"])
def test_a_repository_file_blocks_from_any_folder_and_link(
    home: Path, codex: Path, monkeypatch: pytest.MonkeyPatch, git: str
) -> None:
    repo = home / "repo"
    (repo / "sub" / "deep").mkdir(parents=True)
    if git == "file":
        (repo / ".git").write_text("gitdir: x")
    else:
        (repo / ".git").mkdir()
    if git in ("real", "nested empty folder"):
        (repo / ".git" / "HEAD").write_text("ref")
    if git == "nested empty folder":
        (repo / "sub" / ".git").mkdir()
    (home / "link").symlink_to(repo / "sub" / "deep")
    places = [str(repo / "sub" / "deep"), str(home / "link")]
    assert not any(_blocked(monkeypatch, "--project", place) for place in places)
    (repo / ".codex").mkdir()
    (repo / ".codex" / "config.toml").write_text("[mcp_servers.tool]\nenabled = false\n")
    assert all(_blocked(monkeypatch, "--project", place) for place in places)


@pytest.mark.parametrize("linked", ["file", "folder"])
def test_a_project_link_to_the_main_file_blocks(
    home: Path, codex: Path, monkeypatch: pytest.MonkeyPatch, linked: str
) -> None:
    # Codex reads the link as a project file, over the profile, so the server is off there.
    (codex / "config.toml").write_text('[mcp_servers.tool]\ncommand = "tool"\nenabled = false\n')
    (codex / "work.config.toml").write_text("[mcp_servers.tool]\nenabled = true\n")
    everything = ["check", "--connect-all", "--connect-sources"]
    seen = record_connections(monkeypatch)
    CliRunner().invoke(cli.main, everything)
    assert seen == ["codex:tool@work"]
    if linked == "file":
        (home / ".codex").mkdir()
        (home / ".codex" / "config.toml").symlink_to(codex / "config.toml")
    else:
        (home / ".codex").symlink_to(codex)
    CliRunner().invoke(cli.main, everything)
    CliRunner().invoke(cli.main, ["check", "--connect", "--server", "codex:workstation:tool@work"])
    assert seen == ["codex:tool@work"]


def test_the_main_file_itself_does_not_block(
    home: Path, codex: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    codex.rename(home / ".codex")
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    (home.parent / "link-home").symlink_to(home)
    assert not _blocked(monkeypatch) and not _blocked(
        monkeypatch, "--project", str(home.parent / "link-home")
    )


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a folder it cannot open")
@pytest.mark.parametrize("name", [".codex", "etc"])
def test_a_folder_that_cannot_be_opened_blocks(
    home: Path, codex: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    (home / name).mkdir()
    assert not _blocked(monkeypatch)
    (home / name).chmod(0)
    try:
        assert _blocked(monkeypatch)
    finally:
        (home / name).chmod(0o700)


@pytest.mark.parametrize("name", ["config.toml", "work.config.toml"])
def test_other_project_root_markers_block(
    home: Path, codex: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    text = (codex / name).read_text() if (codex / name).exists() else ""
    (codex / name).write_text('project_root_markers = [".hg"]\n' + text)
    assert _blocked(monkeypatch)
    result = CliRunner().invoke(cli.main, ["check", "--connect", "--server", "codex:workstation:tool"])
    shown = "".join(result.output.split())
    assert name in shown and "removethatsetting" in shown and "movethatfileaway" not in shown


def test_redact_hides_the_profile_name(home: Path, codex: Path) -> None:
    (codex / "jane-broken.config.toml").write_text("[broken")
    (codex / "jane-work.config.toml").write_text(CODEX_PROFILE)
    for word in ("codex", "stdio", "workstation"):
        (codex / f"{word}.config.toml").write_text(CODEX_PROFILE)
    text = CliRunner().invoke(cli.main, ["check", "--json", "--redact"]).stdout
    assert "jane" not in text and '"profile": "profile-02"' in text
    assert "/codex.config.toml" not in text and '"client": "codex"' in text
