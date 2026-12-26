"""One line per exact name; doubts are notes, never findings; secrets reach no output; old reports load."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import claude_list, cli, sightings
from mcp_audit.models import AuditReport, ClientType, ServerConfig
from mcp_audit.sightings import ProgramOutput, Sighting
from mcp_audit.source_merge import describe, merge_sources
from tests.sources_helpers import record_connections

SECRETS = ("SENTINELARG9", "SENTINELENV9", "SENTINELPASS9", "SENTINELURL9", "SENTINELTOML9")
PS = """  200  300 /y/bin/personal-ops-mcp --token SENTINELARG9
  300    1 /Applications/Codex.app/Contents/Resources/codex app-server
  400    1 npm exec @modelcontextprotocol/server-github
  410  400 node /x/node_modules/.bin/mcp-server-github --token SENTINELARG9
  500    1 npx -y @acme-private/payroll-mcp --key SENTINELARG9
  600    1 docker run -i --rm -e TOKEN=SENTINELENV9 example/mcp --password SENTINELPASS9 word
"""
CLI_LIST = "personal-ops: /home/u/bin/personal-ops-mcp --key SENTINELARG9 - ✓ Connected\n"


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    h = tmp_path / "home"
    (h / ".codex").mkdir(parents=True)
    (h / ".codex" / "config.toml").write_text(
        '[mcp_servers.personal-ops]\ncommand = "/y/bin/personal-ops-mcp"\n'
        'args = ["--api-key", "SENTINELARG9", "https://u:SENTINELPASS9@h.example.test/x?token=SENTINELURL9"]\n'
        '[mcp_servers.personal-ops.env]\nAPI_TOKEN = "SENTINELENV9"\n'
    )
    url = "https://u:SENTINELPASS9@r.example.test/mcp?token=SENTINELURL9"
    servers = {
        "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]},
        "remote": {"type": "http", "url": url},
    }
    (h / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.delenv("CODEX_HOME")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sightings, "_run_ps", lambda: ProgramOutput(0, PS))
    monkeypatch.setattr(claude_list, "run_claude_mcp_list", lambda: ProgramOutput(0, CLI_LIST))
    return h


def _json(*args: str) -> dict[str, object]:
    return json.loads(CliRunner().invoke(cli.main, [*args, "--json"]).stdout)  # type: ignore[no-any-return]


def _notes(report: dict[str, object], key: str = "source_inventory") -> dict[str, tuple[object, object]]:
    return {e["name"]: (e["may_be"], e["note"]) for e in report[key]}  # type: ignore[attr-defined]


def test_a_configured_server_that_runs_gives_no_alarm(home: Path) -> None:
    for command, key in (("inspect", "merged"), ("check", "source_inventory")):
        report = _json(command, "--running", "--from-claude-cli")
        assert _notes(report, key) == {
            "github": ([], None),
            "remote": ([], None),
            "personal-ops": ([], None),
            "personal-ops-mcp": ([{"name": "personal-ops", "switched_off": False}], None),
            "@modelcontextprotocol/server-github": ([{"name": "github", "switched_off": False}], None),
            "@acme-private/payroll-mcp": ([], "no_source"),
        }
    text = " ".join(CliRunner().invoke(cli.main, ["inspect", "--running"]).output.split())
    assert "server-github: process [may be `github`]" in text
    assert "payroll-mcp: process [running, no source has this name]" in text
    assert "1 other processes mention MCP in their command line" in text


def test_seen_servers_change_no_warning_finding_or_estimate(home: Path) -> None:
    plain, seen = _json("check"), _json("check", "--running", "--from-claude-cli")
    for key in ("warnings", "config_health_findings", "review_summary", "coverage"):
        assert plain[key] == seen[key], key


def test_seen_servers_leave_the_grade(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from mcp_audit.connector import ServerConnector
    from mcp_audit.models import ServerAudit

    async def connected(self: ServerConnector, srv: ServerConfig, **_: object) -> ServerAudit:
        return ServerAudit(server=srv, connection_status="connected")

    monkeypatch.setattr(ServerConnector, "connect", connected)
    base = ("check", "--client", "claude_code", "--connect-all")
    grades = [_json(*base, *extra)["review_summary"]["grade"] for extra in ((), ("--running",))]  # type: ignore[index]
    assert grades[0] is not None and grades[0] == grades[1]


def _payroll(*args: str) -> tuple[object, object, str]:
    """The note in both JSON outputs, and the terminal text, for a running server no config names."""
    name, flags = "@acme-private/payroll-mcp", ["--running", *args]
    text = " ".join(CliRunner().invoke(cli.main, ["inspect", *flags]).output.split())
    return _notes(_json("check", *flags))[name][1], _notes(_json("inspect", *flags), "merged")[name][1], text


def test_the_mark_says_whether_every_source_was_read(home: Path, tmp_path: Path) -> None:
    config = tmp_path / "one.json"
    config.write_text(json.dumps({"mcpServers": {"x": {"command": "x"}}}))
    for whole in ([], ["--config", str(config), "--include-discovered"]):
        *notes, text = _payroll(*whole)
        assert notes == ["no_source"] * 2
        assert "[running, no source has this name]" in text and "Some sources" not in text
    for narrow in (["--client", "cursor"], ["--config", str(config)]):
        *notes, text = _payroll(*narrow)
        assert notes == ["sources_incomplete"] * 2 and "in no source that was read" in text


@pytest.mark.parametrize("gap", ["broken file", "other project", "unread layer", "failed list"])
def test_a_source_that_was_not_read_changes_the_mark(
    home: Path, monkeypatch: pytest.MonkeyPatch, gap: str
) -> None:
    if gap == "broken file":
        (home / ".cursor").mkdir()
        (home / ".cursor" / "mcp.json").write_text("{broken")
    elif gap == "other project":
        config = json.loads((home / ".claude.json").read_text())
        (home / ".claude.json").write_text(
            json.dumps({**config, "projects": {"/x/other": {"mcpServers": {}}}})
        )
    elif gap == "unread layer":
        (home.parent / ".codex").mkdir()
        (home.parent / ".codex" / "config.toml").write_text("")
    else:
        monkeypatch.setattr(
            claude_list, "run_claude_mcp_list", lambda: ProgramOutput(None, "", timed_out=True)
        )
    *notes, text = _payroll("--from-claude-cli")
    assert notes == ["sources_incomplete"] * 2
    assert "[running, in no source that was read]" in text and "no source has this name" not in text
    assert "Some sources were not read, so a running server can be configured there." in text


@pytest.mark.parametrize(
    "launch",
    [
        ("bash", "-c", "npx -y thing-mcp --x"),
        ("bash", "-lc", "npx -y thing-mcp"),
        ("uv", "run", "--directory", "/x/My Folder", "thing-mcp"),
        ("uv", "--directory", "/x", "run", "python", "-m", "thing_mcp"),
        ("/usr/bin/env", "A=1", "B=two words", "npx", "thing-mcp"),
        ("uvx", "--from", "git+https://h.example.test/x", "thing-mcp"),
    ],
)
def test_launch_forms_lead_back_to_the_entry(launch: tuple[str, ...]) -> None:
    name = "thing_mcp" if "-m" in launch else "thing-mcp"
    thing = _server("thing", *launch)
    entry = merge_sources([thing], [Sighting(name=name, origin="process")])[-1]
    assert "[may be `thing`]" in describe(entry)
    off = merge_sources(
        [thing.model_copy(update={"enabled": False})], [Sighting(name=name, origin="process")]
    )
    assert "[may be `thing`, which is switched off]" in describe(off[-1])


def _server(name: str, command: str, *args: str) -> ServerConfig:
    return ServerConfig(
        name=name, client=ClientType.CLAUDE_CODE, config_path="/c", command=command, args=list(args)
    )


def test_only_an_equal_name_joins_two_entries() -> None:
    for command, *args in (
        ("docker", "run", "x/mcp"),
        ("npx", "mcp-remote", "https://h.test"),
        ("node", "a.js"),
    ):
        servers = [_server(name, command, *args) for name in ("one", "two", "o-ne")]
        merged = {e.name: e for e in merge_sources(servers, [Sighting(name="One", origin="process")])}
        assert set(merged) == {"one", "two", "o-ne", "One"} and merged["One"].note
    running = [Sighting(name="mcp-remote", origin="process")]
    two = [_server(name, "npx", "mcp-remote") for name in ("one", "two")]
    assert "[may be `one`, `two`]" in describe(merge_sources(two, running)[0])
    hidden = [Sighting(name="<redacted>", origin="process")] * 2
    assert len(merge_sources([], hidden)) == 2
    secret = [_server(f"token=SENTINELARG9{end}", "x") for end in ("aaaaaaaa", "bbbbbbbb")]
    assert len(merge_sources(secret, [])) == 2


def test_a_switched_off_server_does_not_count_as_configured() -> None:
    off = Sighting(name="x-mcp", origin="claude_cli", enabled=False)
    running = Sighting(name="x-mcp", origin="process")
    entry = merge_sources([], [off, running])[0]
    assert not entry.configured and entry.note == "switched_off"
    assert "claude_cli (disabled)" in describe(entry)
    assert merge_sources([_server("x-mcp", "y")], [off, running])[0].note is None


def test_connect_lists_the_selected_server_only(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    record_connections(monkeypatch)
    connect = ["check", "--connect", "--server", "claude_code:workstation:remote"]
    assert set(_notes(_json(*connect))) == {"remote"}
    scan_mode = ["check", "--include-discovered", "--scan-compatible-sources"]
    for args in (connect, scan_mode):
        assert CliRunner().invoke(cli.main, [*args, "--running"]).exit_code == 2


def test_planted_secrets_reach_no_output(home: Path, tmp_path: Path) -> None:
    runner = CliRunner()
    paths = {name: tmp_path / name for name in ("r.json", "r.sarif", "r.html", "i.json")}
    common = ["--include-discovered", "--from-claude-cli", "--running"]
    result = runner.invoke(
        cli.main,
        [
            "check",
            *common,
            "--details",
            "--output-json",
            str(paths["r.json"]),
            "--sarif",
            str(paths["r.sarif"]),
            "--html",
            str(paths["r.html"]),
        ],
    )
    assert result.exit_code in (0, 1), result.output
    stdout_json = runner.invoke(cli.main, ["check", *common, "--json"])
    redacted = runner.invoke(cli.main, ["check", *common, "--json", "--redact"])
    inspect_text = runner.invoke(cli.main, ["inspect", *common, "--details"])
    inspect_json = runner.invoke(cli.main, ["inspect", *common, "--json"])
    (home / ".codex" / "config.toml").write_text('[mcp_servers.x\ncommand = "SENTINELTOML9"\n')
    broken = runner.invoke(cli.main, ["check", *common, "--details"])
    bad_dest = runner.invoke(
        cli.main, ["check", *common, "--output-json", str(tmp_path / "no" / "dir" / "x.json")]
    )
    surfaces = {
        "console": result.output,
        "json file": paths["r.json"].read_text(),
        "sarif": paths["r.sarif"].read_text(),
        "html": paths["r.html"].read_text(),
        "json stdout": stdout_json.output,
        "redacted json": redacted.output,
        "inspect console": inspect_text.output,
        "inspect json": inspect_json.output,
        "parse error": broken.output,
        "error": bad_dest.output,
    }
    for label, text in surfaces.items():
        assert text.strip(), label
        for secret in SECRETS:
            assert secret not in text, (label, secret)
    assert "SENTINEL" not in json.dumps(json.loads(redacted.output))


def test_redact_hides_every_name_and_keeps_the_fixed_words(home: Path) -> None:
    servers = {
        name: {"command": "tool"} for name in ("process", "a", "source", "no_source", "@acme-private/other")
    }
    (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    text = json.dumps(report := _json("check", "--running", "--redact"))
    assert "acme-private" not in text and "payroll" not in text
    inventory = report["source_inventory"]
    assert all(entry["name"].startswith("server-") for entry in inventory)  # type: ignore[attr-defined]
    kinds = {ref["kind"] for entry in inventory for ref in entry["sources"]}  # type: ignore[attr-defined]
    assert kinds == {"claude_code", "codex", "process"}
    assert "no_source" in {entry["note"] for entry in inventory}  # type: ignore[attr-defined]


def test_redact_works_when_a_server_is_named_like_a_report_word(home: Path) -> None:
    words = ["cwd", "high", "low", "medium", "network", "workstation", "partial", "skipped", "complete"]
    words += ["not_run", "not_requested", "untrusted_server_metadata", "stdio", "codex", "attempted"]
    launch = {"command": "sh", "args": ["-c", "curl https://h.example.test"], "env": {"API_KEY": "x"}}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": dict.fromkeys(words, launch)}))
    (home / ".codex" / "config.toml").write_text('[mcp_servers.network]\ncommand = "x"\ncwd = "/x"\n')
    checks = ("--inject-check", "--ssrf-check", "--egress-check", "--trifecta-check", "--shadow-check")
    report = _json("check", "--running", "--redact", *checks)
    names = {audit["server"]["name"] for audit in report["audits"]}  # type: ignore[attr-defined]
    assert len(names) == len(words) and all(name.startswith("server-") for name in names)


def test_redact_hides_profiles_in_the_list_too(home: Path) -> None:
    for name in ("codex", "network", "jane"):  # "network" is also a server
        (home / ".codex" / f"{name}.config.toml").write_text('[mcp_servers.network]\ncommand = "x"\n')
    report = _json("check", "--redact")
    profiles = [ref["profile"] for e in report["source_inventory"] for ref in e["sources"]]  # type: ignore[attr-defined]
    assert sorted(filter(None, profiles)) == ["profile-01", "profile-02", "profile-03"]
    assert "jane" not in json.dumps(report)


def test_reports_without_sources_are_unchanged_and_old_reports_load() -> None:
    report = AuditReport.model_validate_json(
        Path("tests/fixtures/reports/sample_audit_report.json").read_text()
    )
    assert report.source_inventory == [] and "source_inventory" not in report.model_dump(mode="json")
    report.source_inventory = merge_sources([], [Sighting(name="x", origin="process")])
    dumped = report.model_dump(mode="json")
    assert AuditReport.model_validate(dumped).source_inventory == report.source_inventory


def test_the_inventory_hides_a_login_in_a_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "user:hunter2@host"
    home.mkdir()
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"one": {"command": "one"}}}))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli.main, ["check", "--json"])
    assert result.exit_code in (0, 1) and "one" in result.stdout and "hunter2" not in result.stdout
