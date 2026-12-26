"""Codex as a source: profiles, switches, withheld names, limits and the connect gate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli
from mcp_audit.discovery.codex import MAX_PROFILE_FILES
from mcp_audit.models import ClientType
from mcp_audit.review_discovery import MAX_CONFIG_BYTES, ReviewSources, review_sources, server_identity
from tests.sources_helpers import make_home, record_connections


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    h = tmp_path / "home"
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    make_home(h)
    monkeypatch.chdir(tmp_path)
    return h


def _read(client: ClientType) -> ReviewSources:
    return review_sources(clients=(client,))


def test_codex_user_and_profile_servers_are_listed(home: Path) -> None:
    found = {
        server_identity(s).removeprefix("codex:workstation:"): s for s in _read(ClientType.CODEX).servers
    }
    assert set(found) == {"alpha_tool", "remote", "profile_only@deep"}
    assert (found["profile_only@deep"].profile, found["alpha_tool"].profile) == ("deep", None)
    remote = found["remote"]
    assert remote.enabled is False
    assert remote.url == "https://remote.example.test/mcp"
    assert remote.headers_keys == ["X-Fixture"]
    assert found["alpha_tool"].env_keys == ["FIXTURE_API_KEY"]
    assert "codex-env-value" not in repr(found) and "header-value" not in repr(found)


def test_oversize_and_linked_codex_files_are_refused(home: Path, tmp_path: Path) -> None:
    config = home / ".codex" / "config.toml"
    config.write_text("# " + "x" * MAX_CONFIG_BYTES + "\n")
    sources = _read(ClientType.CODEX)
    assert any(f"{MAX_CONFIG_BYTES}-byte limit" in status for _, status in sources.paths)
    target = tmp_path / "real.toml"
    target.write_text('[mcp_servers.x]\ncommand = "x"\n')
    config.unlink()
    config.symlink_to(target)
    sources = _read(ClientType.CODEX)
    assert "x" not in {s.name for s in sources.servers if s.profile is None}
    linked = [status for path, status in sources.paths if path.endswith("/config.toml")]
    assert "symlink skipped" in linked[0] and "--config" not in linked[0]


def test_bad_toml_reports_type_only(home: Path) -> None:
    (home / ".codex" / "config.toml").write_text("[mcp_servers.x\ncommand = 'leak-me-not'\n")
    sources = _read(ClientType.CODEX)
    assert sources.errors and "leak-me-not" not in sources.errors[0].reason


def _legacy(home: Path) -> None:
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"legacy": {"command": "legacy-fixture"}}}))


def test_codex_servers_are_reviewed_and_never_started(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _legacy(home)
    seen = record_connections(monkeypatch)
    result = CliRunner().invoke(cli.main, ["check", "--include-discovered", "--connect-all", "--json"])
    assert result.exit_code in (0, 1), result.output
    assert seen == ["claude_code:legacy"]
    assert "source_not_connected" in result.output
    chosen = CliRunner().invoke(cli.main, ["check", "--connect", "--server", "codex:workstation:alpha_tool"])
    assert (
        chosen.exit_code == 1
        and "never started" in " ".join(chosen.output.split())
        and seen == ["claude_code:legacy"]
    )


@pytest.mark.parametrize("switch", ['"false"', "0", "1"])
def test_a_codex_switch_that_is_not_a_boolean_counts_as_off(home: Path, switch: str) -> None:
    (home / ".codex" / "config.toml").write_text(f'[mcp_servers.odd]\ncommand = "odd"\nenabled = {switch}\n')
    sources = _read(ClientType.CODEX)
    assert {s.name: s.enabled for s in sources.servers}["odd"] is False
    assert [error.server_name for error in sources.errors] == ["odd"]


def test_a_broken_file_of_the_selected_client_still_blocks(home: Path) -> None:
    (home / ".codex" / "bad.config.toml").write_text("[broken")
    result = CliRunner().invoke(cli.main, ["check", "--connect", "--server", "codex:workstation:alpha_tool"])
    assert result.exit_code == 1 and "no config diagnostics" in " ".join(result.output.split())


def test_client_options_keep_the_policy_result_of_the_older_set(home: Path, tmp_path: Path) -> None:
    _legacy(home)
    policy = tmp_path / "policy.yaml"
    policy.write_text("allow_servers: [legacy]\n")
    base = ["check", "--policy", str(policy)]
    assert CliRunner().invoke(cli.main, base).exit_code == 2
    assert CliRunner().invoke(cli.main, [*base, "--client", "claude_code"]).exit_code == 0


OFF = '[mcp_servers.tool]\ncommand = "tool"\nenabled = false\n'
ON = '[mcp_servers.tool]\ncommand = "tool"\n'


@pytest.mark.parametrize(
    ("main", "profile", "on"),
    [
        (OFF, '[mcp_servers.tool]\nargs = ["x"]\n', []),
        (OFF, "[mcp_servers.tool]\nenabled = true\n", ["tool@deep"]),
        (ON, "[mcp_servers.tool]\nenabled = false\n", ["tool"]),
        ("[broken", '[mcp_servers.tool]\ncommand = "tool"\nenabled = true\n', []),
        ("mcp_servers = 5", ON, []),
        (None, ON, ["tool@deep"]),
    ],
)
def test_a_profile_is_read_over_the_main_file(
    home: Path, main: str | None, profile: str, on: list[str]
) -> None:
    """``on`` lists the entries that count as switched on; a main file nobody can read switches them off."""
    (home / ".codex" / "config.toml").unlink()
    if main is not None:
        (home / ".codex" / "config.toml").write_text(main)
    (home / ".codex" / "deep.config.toml").write_text(profile)
    found = _read(ClientType.CODEX).servers
    assert (
        sorted(
            server_identity(s).split(":")[-1] for s in found if s.name == "tool" and s.enabled is not False
        )
        == on
    )


def test_a_partial_profile_gives_no_false_findings(home: Path) -> None:
    (home / ".codex" / "config.toml").write_text(ON + '[mcp_servers.tool.env]\nBASE = "1"\n')
    (home / ".codex" / "deep.config.toml").write_text('[mcp_servers.tool.env]\nMORE = "2"\n')
    variant = next(s for s in _read(ClientType.CODEX).servers if s.profile)
    assert (variant.command, variant.env_keys) == ("tool", ["BASE", "MORE"])
    report = json.loads(CliRunner().invoke(cli.main, ["check", "--json"]).stdout)
    assert report["config_health_findings"] == []


def test_every_source_left_out_is_reported(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for index in range(MAX_PROFILE_FILES + 2):
        (home / ".codex" / f"p{index:03}.config.toml").write_text("")
    # "deep" is one more than the loop made.
    assert [e.reason for e in _read(ClientType.CODEX).errors] == [
        "3 profile files over the 64 limit not read"
    ]
    monkeypatch.setattr("mcp_audit.discovery.codex.os.listdir", lambda _: ["bad\udcff.config.toml"])
    result = CliRunner().invoke(cli.main, ["inspect", "--client", "codex"])
    assert result.exit_code == 0 and "not valid UTF-8" in " ".join(result.output.split())

    def refuse(path: object) -> None:
        raise PermissionError("no")

    monkeypatch.setattr("mcp_audit.discovery.codex.os.listdir", refuse)
    assert any("cannot be listed" in error.reason for error in _read(ClientType.CODEX).errors)


def test_inspect_marks_profile_and_disabled_servers(home: Path) -> None:
    rows = {
        row["identity"]: row
        for row in json.loads(CliRunner().invoke(cli.main, ["inspect", "--json"]).output)["servers"]
    }
    profile = rows["codex:workstation:profile_only@deep"]
    assert (profile["always_on"], profile["profile"]) == (False, "deep")
    assert rows["codex:workstation:remote"]["enabled"] is False
    text = " ".join(CliRunner().invoke(cli.main, ["inspect"]).output.split())
    assert "not always on (profile deep)" in text and "disabled" in text


def test_commands_refuse_what_they_do_not_read(home: Path) -> None:
    scan_mode = ["check", "--include-discovered", "--scan-compatible-sources", "--client", "codex"]
    for args in (scan_mode, ["check", "--connect-sources"]):
        assert CliRunner().invoke(cli.main, args).exit_code == 2
    assert CliRunner().invoke(cli.main, ["discover", "--client", "codex"]).exit_code == 1
    assert CliRunner().invoke(cli.main, ["watch", "--client", "codex"]).exit_code != 0


@pytest.mark.parametrize("target", ["config.toml", "deep.config.toml"])
def test_a_report_is_never_written_over_a_codex_file(home: Path, target: str) -> None:
    path = home / ".codex" / target
    before = path.read_bytes()
    result = CliRunner().invoke(cli.main, ["check", "--output-json", str(path)])
    assert result.exit_code == 2 and path.read_bytes() == before


def test_redact_keeps_client_and_profile_fields_when_servers_are_named_like_them(
    home: Path, tmp_path: Path
) -> None:
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"codex": {"command": "x"}}}))
    out = tmp_path / "o.json"
    result = CliRunner().invoke(cli.main, ["check", "--redact", "--output-json", str(out)])
    assert result.exit_code in (0, 1) and out.exists()
    clients = {a["server"]["client"] for a in json.loads(out.read_text())["audits"]}
    assert clients == {"claude_code", "codex"}
