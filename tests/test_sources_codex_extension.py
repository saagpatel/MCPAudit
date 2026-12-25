"""Codex and Claude extension sources: listing, switches, limits and the connect gate."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli
from mcp_audit.connector import ServerConnector
from mcp_audit.discovery.extension import extensions_root
from mcp_audit.models import ClientType, ServerConfig
from mcp_audit.review_discovery import MAX_CONFIG_BYTES, review_sources, server_identity
from tests.sources_helpers import make_home


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    h = tmp_path / "home"
    monkeypatch.setenv("HOME", str(h))
    make_home(h)
    monkeypatch.chdir(tmp_path)
    return h


def _by_identity(servers: list[ServerConfig]) -> dict[str, ServerConfig]:
    return {server_identity(s): s for s in servers}


def test_codex_user_and_profile_servers_are_listed(home: Path) -> None:
    found = _by_identity(review_sources(include_discovered=True, clients=(ClientType.CODEX,)).servers)
    assert set(found) == {
        "codex:workstation:alpha_tool",
        "codex:workstation:remote",
        "codex:workstation:profile_only@deep",
    }
    assert found["codex:workstation:profile_only@deep"].profile == "deep"
    assert found["codex:workstation:alpha_tool"].profile is None
    assert found["codex:workstation:remote"].enabled is False
    remote = found["codex:workstation:remote"]
    assert remote.url == "https://remote.example.test/mcp"
    assert "REMOTE_BEARER" in remote.env_keys and remote.headers_keys == ["X-Fixture"]
    assert found["codex:workstation:alpha_tool"].env_keys == ["FIXTURE_API_KEY"]
    assert "codex-env-value" not in repr(found) and "header-value" not in repr(found)


def test_extensions_report_their_switch_and_isolate_a_broken_manifest(home: Path) -> None:
    sources = review_sources(include_discovered=True, clients=(ClientType.CLAUDE_EXTENSION,))
    found = {s.name: s for s in sources.servers}
    assert set(found) == {"on-ext", "off-ext", "unset-ext"}
    assert (found["on-ext"].enabled, found["off-ext"].enabled, found["unset-ext"].enabled) == (
        True,
        False,
        None,
    )
    assert found["on-ext"].transport.value == "stdio" and found["on-ext"].env_keys == ["EXT_SECRET"]
    assert sources.errors and "ext.broken" in sources.errors[0].path
    assert "ext-env-value" not in repr(found)


def test_oversize_and_linked_codex_files_are_refused(home: Path, tmp_path: Path) -> None:
    config = home / ".codex" / "config.toml"
    config.write_text("# " + "x" * MAX_CONFIG_BYTES + "\n")
    sources = review_sources(include_discovered=True, clients=(ClientType.CODEX,))
    assert any(f"{MAX_CONFIG_BYTES}-byte limit" in status for _, status in sources.paths)
    target = tmp_path / "real.toml"
    target.write_text('[mcp_servers.x]\ncommand = "x"\n')
    config.unlink()
    config.symlink_to(target)
    sources = review_sources(include_discovered=True, clients=(ClientType.CODEX,))
    assert "x" not in {s.name for s in sources.servers if s.profile is None}
    assert any("symlink skipped" in status for path, status in sources.paths if path.endswith("config.toml"))


def test_bad_toml_reports_type_only(home: Path) -> None:
    (home / ".codex" / "config.toml").write_text("[mcp_servers.x\ncommand = 'leak-me-not'\n")
    sources = review_sources(include_discovered=True, clients=(ClientType.CODEX,))
    assert sources.errors and "leak-me-not" not in sources.errors[0].reason


def _connected(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []
    real = ServerConnector.skip_connect_audit

    async def fake_connect(self: ServerConnector, srv: ServerConfig, **_: object):  # type: ignore[no-untyped-def]
        seen.append(f"{srv.client.value}:{srv.name}")
        return real(self, srv)

    monkeypatch.setattr(ServerConnector, "connect", fake_connect)
    return seen


def _legacy(home: Path) -> None:
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"legacy": {"command": "legacy-fixture"}}}))


def test_connect_all_never_reaches_new_sources_unasked(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _legacy(home)
    seen = _connected(monkeypatch)
    result = CliRunner().invoke(cli.main, ["check", "--include-discovered", "--connect-all", "--json"])
    assert result.exit_code in (0, 1), result.output
    assert seen == ["claude_code:legacy"]
    assert "source_not_connected" in result.output


def test_connect_sources_opts_in_but_never_starts_a_disabled_server(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _legacy(home)
    seen = _connected(monkeypatch)
    result = CliRunner().invoke(
        cli.main, ["check", "--include-discovered", "--connect-all", "--connect-sources", "--json"]
    )
    assert result.exit_code in (0, 1), result.output
    assert sorted(seen) == sorted(
        [
            "claude_code:legacy",
            "codex:alpha_tool",
            "codex:profile_only",
            "claude_extension:on-ext",
            "claude_extension:unset-ext",
        ]
    )


def test_inspect_marks_profile_and_disabled_servers(home: Path) -> None:
    result = CliRunner().invoke(cli.main, ["inspect", "--json"])
    rows = {row["identity"]: row for row in json.loads(result.output)["servers"]}
    assert rows["codex:workstation:profile_only@deep"]["always_on"] is False
    assert rows["codex:workstation:profile_only@deep"]["profile"] == "deep"
    assert rows["codex:workstation:alpha_tool"]["always_on"] is True
    assert rows["claude_extension:workstation:off-ext"]["enabled"] is False
    text = CliRunner().invoke(cli.main, ["inspect"]).output
    text = " ".join(text.split())
    assert "not always on (profile deep)" in text and "disabled" in text


def test_new_fields_appear_only_when_a_source_sets_them(home: Path) -> None:
    servers = review_sources(include_discovered=True, clients=(ClientType.CODEX,)).servers
    dumped = {s.name: s.model_dump(mode="json") for s in servers}
    assert dumped["profile_only"]["profile"] == "deep"
    assert dumped["remote"]["enabled"] is False
    plain = ServerConfig(name="x", client=ClientType.CURSOR, config_path="/c").model_dump(mode="json")
    assert "profile" not in plain and "enabled" not in plain
    assert ServerConfig.model_validate(plain).profile is None


def test_explicit_connect_of_one_source_server_is_honored(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shutil.rmtree(extensions_root() / "ext.broken")
    seen = _connected(monkeypatch)
    result = CliRunner().invoke(
        cli.main,
        ["check", "--include-discovered", "--connect", "--server", "codex:workstation:alpha_tool", "--json"],
    )
    assert result.exit_code in (0, 1), result.output
    assert seen == ["codex:alpha_tool"]


def test_client_filter_accepts_the_new_sources(home: Path) -> None:
    data = CliRunner().invoke(cli.main, ["inspect", "--client", "claude-extension", "--json"])
    names = {row["identity"] for row in json.loads(data.output)["servers"]}
    assert names == {
        "claude_extension:workstation:on-ext",
        "claude_extension:workstation:off-ext",
        "claude_extension:workstation:unset-ext",
    }
