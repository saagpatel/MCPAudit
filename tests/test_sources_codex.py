"""Codex as a source: profiles, switches, withheld names, limits and the connect gate."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from mcp_audit import cli
from mcp_audit.discovery.codex import MAX_PROFILE_FILES, NAME_WITHHELD
from mcp_audit.models import ClientType
from mcp_audit.review_discovery import MAX_CONFIG_BYTES, ReviewSources, review_sources, server_identity
from tests.sources_helpers import CODEX_PROFILE, make_home, record_connections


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
    assert "REMOTE_BEARER" in remote.env_keys and remote.headers_keys == ["X-Fixture"]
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


def test_connect_all_never_reaches_new_sources_unasked(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _legacy(home)
    seen = record_connections(monkeypatch)
    result = CliRunner().invoke(cli.main, ["check", "--include-discovered", "--connect-all", "--json"])
    assert result.exit_code in (0, 1), result.output
    assert seen == ["claude_code:legacy"]
    assert "source_not_connected" in result.output


@pytest.mark.parametrize("switch", ['"false"', "0", "1"])
def test_a_codex_switch_that_is_not_a_boolean_counts_as_off(
    home: Path, monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    (home / ".codex" / "config.toml").write_text(f'[mcp_servers.odd]\ncommand = "odd"\nenabled = {switch}\n')
    sources = _read(ClientType.CODEX)
    assert {s.name: s.enabled for s in sources.servers}["odd"] is False
    assert [error.server_name for error in sources.errors] == ["odd"]
    seen = record_connections(monkeypatch)
    CliRunner().invoke(cli.main, ["check", "--connect-all", "--connect-sources", "--json"])
    assert "codex:profile_only@deep" in seen and "codex:odd" not in seen


def test_a_broken_file_of_the_selected_client_still_blocks(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (home / ".codex" / "bad.config.toml").write_text("[broken")
    seen = record_connections(monkeypatch)
    result = CliRunner().invoke(cli.main, ["check", "--connect", "--server", "codex:workstation:alpha_tool"])
    assert result.exit_code == 1 and "no config diagnostics" in result.output
    assert seen == []


def test_client_options_keep_the_policy_result_of_the_older_set(home: Path, tmp_path: Path) -> None:
    _legacy(home)
    policy = tmp_path / "policy.yaml"
    policy.write_text("allow_servers: [legacy]\n")
    base = ["check", "--policy", str(policy)]
    assert CliRunner().invoke(cli.main, base).exit_code == 2
    assert CliRunner().invoke(cli.main, [*base, "--client", "claude_code"]).exit_code == 0


def _main(home: Path, text: str) -> None:
    (home / ".codex" / "config.toml").write_text(text)


def _profile(home: Path, text: str) -> None:
    (home / ".codex" / "deep.config.toml").write_text(text)


OFF = '[mcp_servers.tool]\ncommand = "tool"\nenabled = false\n'
ALL = ["check", "--connect-all", "--connect-sources", "--json"]


@pytest.mark.parametrize(
    ("main", "profile", "started"),
    [
        (OFF, '[mcp_servers.tool]\nargs = ["x"]\n', []),
        (OFF, "[mcp_servers.tool]\nenabled = true\n", ["codex:tool@deep"]),
        ('[mcp_servers.tool]\ncommand = "tool"\n', "[mcp_servers.tool]\nenabled = false\n", ["codex:tool"]),
        ("[broken", '[mcp_servers.tool]\ncommand = "tool"\nenabled = true\n', []),
        ("mcp_servers = 5", '[mcp_servers.tool]\ncommand = "tool"\n', []),
        (None, '[mcp_servers.tool]\ncommand = "tool"\n', ["codex:tool@deep"]),
    ],
)
def test_a_profile_is_read_over_the_main_file(
    home: Path, monkeypatch: pytest.MonkeyPatch, main: str | None, profile: str, started: list[str]
) -> None:
    (home / ".codex" / "config.toml").unlink()
    if main is not None:
        _main(home, main)
    _profile(home, profile)
    seen = record_connections(monkeypatch)
    CliRunner().invoke(cli.main, ALL)
    assert seen == started


def test_a_partial_profile_gives_no_false_findings(home: Path) -> None:
    _main(home, '[mcp_servers.tool]\ncommand = "tool"\n[mcp_servers.tool.env]\nBASE = "1"\n')
    _profile(home, '[mcp_servers.tool.env]\nMORE = "2"\n')
    variant = next(s for s in _read(ClientType.CODEX).servers if s.profile)
    assert (variant.command, variant.env_keys) == ("tool", ["BASE", "MORE"])
    report = json.loads(CliRunner().invoke(cli.main, ["check", "--json"]).stdout)
    assert report["config_health_findings"] == []


def test_a_switched_off_server_is_refused_before_connecting(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _main(home, OFF + '[mcp_servers.moved]\ncommand = "bin/moved"\ncwd = "/srv/moved"\n')
    seen = record_connections(monkeypatch)
    for name, reason in (("tool", "switched off"), ("moved", "working folder")):
        args = ["check", "--connect", "--server", f"codex:workstation:{name}"]
        result = CliRunner().invoke(cli.main, args)
        assert result.exit_code == 1 and reason in " ".join(result.output.split())
        assert "Connecting to" not in result.output
    report = json.loads(CliRunner().invoke(cli.main, ALL).stdout)
    assert "codex:moved" not in seen and seen == ["codex:profile_only@deep"]
    assert "missing_local_binary" not in {f["finding_type"] for f in report["config_health_findings"]}
    messages = " ".join(w["message"] for w in report["warnings"])
    assert "working folder (cwd)" in messages and "Use --connect-sources" not in messages


def test_a_secret_in_a_name_field_is_withheld(home: Path, tmp_path: Path) -> None:
    _main(
        home,
        '[mcp_servers.http]\nurl = "https://h.example.test/mcp"\nbearer_token_env_var = "sk-LEAK1-value"\n'
        'env_http_headers = { X-Team = "TEAM_VAR", X-Key = "Bearer LEAK2" }\n'
        'http_headers_helper_env_vars = ["HELPER_VAR"]\n'
        '[mcp_servers.local]\ncommand = "local"\n'
        'env_vars = ["PLAIN", { name = "TABLED", source = "local" }, "LEAK3=value", '
        '"AKIAIOSFODNN7EXAMPLE", "JBSWY3DPEHPK3PXPJBSWY3DP"]\n'
        '[mcp_servers.bad]\ncommand = "bad"\nenv_vars = [5]\n',
    )
    sources = _read(ClientType.CODEX)
    found = {s.name: s for s in sources.servers}
    assert found["http"].headers_keys == ["X-Team", "X-Key"]
    assert found["http"].env_keys == [NAME_WITHHELD, "TEAM_VAR", "HELPER_VAR"]
    assert found["local"].env_keys == ["PLAIN", "TABLED", NAME_WITHHELD]
    assert {e.server_name for e in sources.errors} == {"bad"}
    html = tmp_path / "r.html"
    texts = [CliRunner().invoke(cli.main, ["inspect", *flag]).output for flag in (["--details"], ["--json"])]
    texts.append(CliRunner().invoke(cli.main, ["check", "--json", "--html", str(html)]).output)
    for text in (*texts, html.read_text()):
        assert not any(secret in text for secret in ("LEAK", "AKIA", "JBSWY"))


@pytest.mark.parametrize("name", ["project/.codex/config.toml", "etc/config.toml", "etc/requirements.toml"])
def test_an_unread_codex_file_stops_every_codex_connection(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    _legacy(home)
    project = tmp_path / "project"
    for folder in (project / ".git", project / "sub", tmp_path / ".codex", (tmp_path / name).parent):
        folder.mkdir(parents=True, exist_ok=True)
    (project / ".git" / "HEAD").write_text("ref")
    (tmp_path / ".codex" / "config.toml").write_text("")  # above the Git root, so Codex never reads it
    (tmp_path / name).write_text("[mcp_servers.alpha_tool]\nenabled = false\n")
    monkeypatch.setattr("mcp_audit.discovery.codex.SYSTEM_FOLDER", tmp_path / "etc")
    monkeypatch.setenv("CODEX_HOME", str((home / ".codex").rename(tmp_path / "moved")))
    monkeypatch.chdir(project / "sub")
    seen = record_connections(monkeypatch)
    report = json.loads(CliRunner().invoke(cli.main, ALL).stdout)
    one = ["check", "--connect", "--server", "codex:workstation:alpha_tool"]
    result = CliRunner().invoke(cli.main, one)
    assert result.exit_code == 1 and "Connecting to" not in result.output
    shown = "".join(result.output.split())
    assert str(tmp_path / name) in shown and "movethatfileaway" in shown and seen == ["claude_code:legacy"]
    unread = [w["message"] for w in report["warnings"] if w["code"] == "codex_config_not_read"]
    assert len(unread) == 1 and str(tmp_path / name) in unread[0]
    assert report["coverage"]["config_health"]["state"] == "partial"


def test_the_main_file_is_read_once(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from mcp_audit.discovery import codex

    for index in range(5):
        (home / ".codex" / f"p{index}.config.toml").write_text(CODEX_PROFILE)
    spy = Mock(wraps=codex._server_table)
    monkeypatch.setattr(codex, "_server_table", spy)
    _read(ClientType.CODEX)
    names = [call.args[1].name for call in spy.call_args_list]
    assert names.count("config.toml") == 2  # for itself and for all profiles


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


def test_a_codex_folder_that_is_a_link_to_nowhere_is_reported_not_absent(home: Path) -> None:
    import shutil

    shutil.rmtree(home / ".codex")
    (home / ".codex").symlink_to(home / "unplugged-disk" / "codex")
    sources = _read(ClientType.CODEX)
    statuses = [status for path, status in sources.paths if path.endswith("/.codex/config.toml")]
    assert statuses and statuses[0].startswith("skipped:") and "leads nowhere" in statuses[0]
    assert sources.errors


def test_redact_keeps_client_and_launch_fields_when_servers_are_named_like_them(
    home: Path, tmp_path: Path
) -> None:
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"codex": {"command": "x"}}}))
    (home / ".codex" / "config.toml").write_text('[mcp_servers.cwd]\ncommand = "x"\ncwd = "/srv"\n')
    out = tmp_path / "o.json"
    result = CliRunner().invoke(cli.main, ["check", "--redact", "--output-json", str(out)])
    assert result.exit_code in (0, 1) and out.exists()
    servers = [a["server"] for a in json.loads(out.read_text())["audits"]]
    assert {s["client"] for s in servers} == {"claude_code", "codex"}
    assert [s["launch_blocker"] for s in servers if "launch_blocker" in s] == ["cwd"]
