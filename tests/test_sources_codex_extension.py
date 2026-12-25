"""Codex and Claude extension sources: listing, switches, limits and the connect gate."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli
from mcp_audit.connector import ServerConnector
from mcp_audit.discovery.codex import MAX_PROFILE_FILES
from mcp_audit.discovery.extension import MAX_EXTENSIONS, extensions_root, settings_path
from mcp_audit.models import ClientType, ServerConfig
from mcp_audit.review_discovery import MAX_CONFIG_BYTES, ReviewSources, review_sources, server_identity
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
    assert [found[name].enabled for name in ("on-ext", "off-ext", "unset-ext")] == [True, False, None]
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
    codex, extension = {"codex:alpha_tool", "codex:profile_only"}, {"on-ext", "unset-ext"}
    assert set(seen) == {"claude_code:legacy"} | codex | {f"claude_extension:{name}" for name in extension}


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


def test_new_fields_stay_out_until_a_source_sets_them() -> None:
    plain = ServerConfig(name="x", client=ClientType.CURSOR, config_path="/c").model_dump(mode="json")
    assert "profile" not in plain and "enabled" not in plain
    assert ServerConfig.model_validate(plain).profile is None


def _read(client: ClientType) -> ReviewSources:
    return review_sources(clients=(client,))


def _extension(ext_id: str, server: object) -> Path:
    manifest = extensions_root() / ext_id / "manifest.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(json.dumps({"name": ext_id, "server": server}))
    return manifest


@pytest.mark.parametrize("switch", ["{not json", '{"isEnabled": "false"}', '{"isEnabled": null}', "[]"])
def test_an_unreadable_extension_switch_counts_as_off(
    home: Path, monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    settings_path(extensions_root() / "ext.on" / "manifest.json").write_text(switch)
    sources = _read(ClientType.CLAUDE_EXTENSION)
    assert {s.name: s.enabled for s in sources.servers}["on-ext"] is False
    assert any("treated as off" in error.reason for error in sources.errors)
    seen = _connected(monkeypatch)
    CliRunner().invoke(cli.main, ["check", "--connect-all", "--connect-sources", "--json"])
    assert "claude_extension:unset-ext" in seen and "claude_extension:on-ext" not in seen


@pytest.mark.parametrize("switch", ['"false"', "0", "1"])
def test_a_codex_switch_that_is_not_a_boolean_counts_as_off(
    home: Path, monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    (home / ".codex" / "config.toml").write_text(f'[mcp_servers.odd]\ncommand = "odd"\nenabled = {switch}\n')
    sources = _read(ClientType.CODEX)
    assert {s.name: s.enabled for s in sources.servers}["odd"] is False
    assert [error.server_name for error in sources.errors] == ["odd"]
    seen = _connected(monkeypatch)
    CliRunner().invoke(cli.main, ["check", "--connect-all", "--connect-sources", "--json"])
    assert "codex:profile_only" in seen and "codex:odd" not in seen


def test_a_broken_file_of_the_selected_client_still_blocks(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (home / ".codex" / "bad.config.toml").write_text("[broken")
    seen = _connected(monkeypatch)
    result = CliRunner().invoke(cli.main, ["check", "--connect", "--server", "codex:workstation:alpha_tool"])
    assert result.exit_code == 1 and "no config diagnostics" in result.output
    assert seen == []


def test_every_source_left_out_is_reported(home: Path, tmp_path: Path) -> None:
    for index in range(MAX_PROFILE_FILES + 2):
        (home / ".codex" / f"p{index:03}.config.toml").write_text("")
    reasons = [error.reason for error in _read(ClientType.CODEX).errors]
    assert reasons == ["3 profile files over the 64 limit not read"]  # "deep" is one more

    (tmp_path / "elsewhere").mkdir()
    (extensions_root() / "ext.linked").symlink_to(tmp_path / "elsewhere")
    _extension("ext.a", ["not an object"])
    _extension("ext.b", {"type": "node", "mcp_config": "node server.js"})
    _extension("ext.c", {"mcp_config": {"command": "x", "platform_overrides": []}})
    errors = {Path(e.path): e.reason for e in _read(ClientType.CLAUDE_EXTENSION).errors}
    assert errors[extensions_root() / "ext.linked"] == "linked extension folder not read"
    fields = {"ext.a": "server", "ext.b": "server.mcp_config", "ext.c": "platform_overrides"}
    for ext_id, field in fields.items():
        assert errors[extensions_root() / ext_id / "manifest.json"].startswith(f"{field} is ")
    for index in range(MAX_EXTENSIONS):
        (extensions_root() / f"many.{index:03}").mkdir()
    reasons = [error.reason for error in _read(ClientType.CLAUDE_EXTENSION).errors]
    assert "7 extensions over the 500 limit not read" in reasons


def test_folders_that_cannot_be_listed_are_reported(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(path: object) -> None:
        raise PermissionError("no")

    monkeypatch.setattr("mcp_audit.discovery.codex.os.listdir", refuse)
    monkeypatch.setattr("mcp_audit.discovery.extension.os.scandir", refuse)
    for client in (ClientType.CODEX, ClientType.CLAUDE_EXTENSION):
        sources = _read(client)
        assert any("cannot be listed" in error.reason for error in sources.errors)
        assert any("cannot be listed" in status for _, status in sources.paths)


def test_platform_overrides_are_applied(home: Path) -> None:
    config = {
        "command": "base",
        "args": ["base.js"],
        "env": {"BASE": "1"},
        "platform_overrides": {sys.platform: {"command": "special", "env": {"EXTRA": "2"}}, "other": {}},
    }
    _extension("ext.o", {"type": "binary", "mcp_config": config})
    server = {s.name: s for s in _read(ClientType.CLAUDE_EXTENSION).servers}["ext.o"]
    assert (server.command, server.args, server.env_keys) == ("special", ["base.js"], ["BASE", "EXTRA"])


def test_placeholders_and_switches_get_their_own_reason(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _extension("ext.p", {"mcp_config": {"command": "node", "args": ["${__dirname}/server.js"]}})
    seen = _connected(monkeypatch)
    result = CliRunner().invoke(cli.main, ["check", "--connect-all", "--connect-sources", "--json"])
    assert "claude_extension:ext.p" not in seen and "claude_extension:unset-ext" in seen
    warned = [w for w in json.loads(result.stdout)["warnings"] if w["code"] == "source_not_connected"]
    messages = {w["servers"][0]: w["message"] for w in warned}
    assert set(messages) == {"ext.p", "off-ext", "remote"}
    assert "placeholder" in messages["ext.p"] and "switched off" in messages["off-ext"]
    assert not any("--connect-sources" in message for message in messages.values())


def test_codex_credential_names_come_from_every_field(home: Path) -> None:
    (home / ".codex" / "config.toml").write_text(
        '[mcp_servers.http]\nurl = "https://h.example.test/mcp"\n'
        'env_http_headers = { X-Team = "TEAM_VAR" }\nhttp_headers_helper_env_vars = ["HELPER_VAR"]\n'
        '[mcp_servers.local]\ncommand = "local"\n'
        'env_vars = ["PLAIN", { name = "TABLED", source = "local" }]\n'
        '[mcp_servers.bad]\ncommand = "bad"\nenv_vars = [5]\n'
    )
    sources = _read(ClientType.CODEX)
    found = {s.name: s for s in sources.servers}
    assert found["http"].headers_keys == ["X-Team"]
    assert found["http"].env_keys == ["TEAM_VAR", "HELPER_VAR"]
    assert found["local"].env_keys == ["PLAIN", "TABLED"]
    assert [(e.server_name, "env_vars" in e.reason) for e in sources.errors] == [("bad", True)]


def test_discover_refuses_a_client_it_does_not_read(home: Path) -> None:
    for client in ("codex", "claude_extension"):
        result = CliRunner().invoke(cli.main, ["discover", "--client", client])
        assert result.exit_code == 1 and "No MCP servers found" not in result.output
        assert f"inspect --client {client}" in " ".join(result.output.split())


def test_connect_sources_needs_a_connect_option(home: Path) -> None:
    result = CliRunner().invoke(cli.main, ["check", "--connect-sources"])
    assert result.exit_code == 2 and "requires --connect or --connect-all" in result.output


def test_client_options_keep_the_policy_result_of_the_older_set(home: Path, tmp_path: Path) -> None:
    _legacy(home)
    policy = tmp_path / "policy.yaml"
    policy.write_text("allow_servers: [legacy]\n")
    base = ["check", "--policy", str(policy)]
    assert CliRunner().invoke(cli.main, base).exit_code == 2
    assert CliRunner().invoke(cli.main, [*base, "--client", "claude_code"]).exit_code == 0
