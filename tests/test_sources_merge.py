"""One line per exact name; doubtful servers are reported; secrets reach no output; old reports load."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli, sightings
from mcp_audit.connector import ServerConnector
from mcp_audit.models import AuditReport, ClientType, ServerConfig
from mcp_audit.sightings import Sighting, parse_ps_output
from mcp_audit.source_merge import merge_sources, running_message
from mcp_audit.source_models import UNNAMED

SECRETS = ("SENTINELARG9", "SENTINELENV9", "SENTINELPASS9", "SENTINELURL9", "SENTINELTOML9")

PS = (
    "  200  300 /usr/bin/node /x/personal-ops/app/dist/src/mcp-server.js --token SENTINELARG9\n"
    "  300    1 /Applications/Codex.app/Contents/Resources/codex app-server\n"
    "  400    1 /usr/bin/node /x/lonely-thing/dist/mcp-server.js\n"
    "  401    1 docker run -i --rm -e TOKEN=SENTINELENV9 example/mcp --password SENTINELPASS9 word\n"
)
CLI_LIST = "personal-ops: /home/u/bin/personal-ops-mcp - ✓ Connected\n"


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    h = tmp_path / "home"
    (h / ".codex").mkdir(parents=True)
    (h / ".codex" / "config.toml").write_text(
        '[mcp_servers.personal-ops]\ncommand = "/y/bin/personal-ops-mcp"\n'
        'args = ["--api-key", "SENTINELARG9", "https://u:SENTINELPASS9@h.example.test/x?token=SENTINELURL9"]\n'
        '[mcp_servers.personal-ops.env]\nAPI_TOKEN = "SENTINELENV9"\n'
    )
    (h / ".claude.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "personal-ops": {
                        "command": "/x/bin/personal-ops-mcp",
                        "args": ["--password=SENTINELARG9"],
                        "env": {"API_TOKEN": "SENTINELENV9"},
                    },
                    "remote": {
                        "type": "http",
                        "url": "https://u:SENTINELPASS9@r.example.test/mcp?token=SENTINELURL9",
                    },
                }
            }
        )
    )
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sightings, "_run_ps", lambda: (0, PS))
    monkeypatch.setattr(sightings, "_run_claude_mcp_list", lambda: (0, CLI_LIST))
    return h


def test_one_server_in_three_places_prints_once_with_three_sources(home: Path) -> None:
    runner = CliRunner()
    data = json.loads(
        runner.invoke(cli.main, ["inspect", "--include-discovered", "--running", "--json"]).output
    )
    entries = [m for m in data["merged"] if m["name"] == "personal-ops"]
    assert len(entries) == 1
    assert {s["kind"] for s in entries[0]["sources"]} == {"claude_code", "codex", "process"}
    assert entries[0]["configured"] and entries[0]["running"]
    text = " ".join(runner.invoke(cli.main, ["inspect", "--include-discovered", "--running"]).output.split())
    block = text.split("Servers by source", 1)[1]
    assert block.count("personal-ops:") == 1


def test_running_server_nobody_configured_is_reported(home: Path, tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    result = CliRunner().invoke(
        cli.main, ["check", "--include-discovered", "--running", "--output-json", str(out), "--details"]
    )
    assert result.exit_code in (0, 1), result.output
    report = json.loads(out.read_text())
    lonely = [m for m in report["source_inventory"] if m["name"] == "lonely-thing"]
    assert lonely and lonely[0]["running"] and not lonely[0]["configured"]
    warned = {
        w["servers"][0]: w["message"] for w in report["warnings"] if w["code"] == "running_not_configured"
    }
    assert set(warned) == {"lonely-thing", UNNAMED}
    assert warned[UNNAMED].startswith("1 running processes mention MCP")
    assert "running, not configured" in " ".join(result.output.split())


def _server(name: str, command: str, *args: str) -> ServerConfig:
    return ServerConfig(
        name=name, client=ClientType.CLAUDE_CODE, config_path="/c", command=command, args=list(args)
    )


def test_a_shared_launch_never_joins_two_names() -> None:
    launches = (
        ("docker", "run", "-i", "example/mcp"),
        ("npx", "mcp-remote", "https://h.example.test/mcp"),
        ("node", "dist/index.js"),
        ("tool", "--token", "SENTINELARG9"),
    )
    for command, *args in launches:
        servers = [_server("one", command, *args), _server("two", command, *args), _server("o-ne", command)]
        running = [Sighting(name=name, origin="process") for name in ("mcp-remote", "One", UNNAMED)]
        merged = {entry.name: entry for entry in merge_sources(servers, running)}
        assert set(merged) == {"one", "two", "o-ne", "mcp-remote", "One", UNNAMED}
        assert {name for name, entry in merged.items() if entry.running_not_configured} == {
            "mcp-remote",
            "One",
            UNNAMED,
        }


def test_a_running_server_that_is_switched_off_is_reported() -> None:
    off = _server("thing-mcp", "x").model_copy(update={"enabled": False})
    running = [Sighting(name="thing-mcp", origin="process")]
    entry = merge_sources([off], running)[0]
    assert entry.running_not_configured and "switched off" in running_message(entry)
    assert not merge_sources([off, _server("thing-mcp", "y")], running)[0].running_not_configured


def test_hidden_names_and_the_word_for_no_name_never_join() -> None:
    secret = ["token=SENTINELARG9aaaaaaaa", "token=SENTINELARG9bbbbbbbb"]
    servers = [_server(name, "x") for name in (*secret, UNNAMED)]
    assert len(merge_sources(servers, [])) == 3
    unnamed = [Sighting(name=UNNAMED, origin="process")] * 3
    entries = [e for e in merge_sources(servers, unnamed) if e.name == UNNAMED]
    assert [e.running_not_configured for e in entries] == [False, True] and entries[1].sources[0].count == 3
    hidden = [Sighting(name="<redacted>", origin="process")] * 2
    assert len(merge_sources([], hidden)) == 2


def test_a_failed_or_cut_source_is_in_every_output(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sightings, "_run_ps", lambda: (1, "SENTINELARG9"))
    monkeypatch.setattr(sightings, "_run_claude_mcp_list", lambda: (0, CLI_LIST + "SENTINELARG9\n"))
    out, html = tmp_path / "e.json", tmp_path / "e.html"
    args = [
        "check",
        "--running",
        "--from-claude-cli",
        "--json",
        "--output-json",
        str(out),
        "--html",
        str(html),
    ]
    stdout = CliRunner().invoke(cli.main, args).stdout
    for text in (stdout, out.read_text(), html.read_text()):
        assert "process listing unavailable (exit status 1)" in text
        assert "claude mcp list: 1 lines not understood" in text
        assert "SENTINEL" not in text


def test_connect_lists_the_selected_server_only(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = ServerConnector.skip_connect_audit

    async def fake(self: ServerConnector, srv: ServerConfig, **_: object):  # type: ignore[no-untyped-def]
        return real(self, srv)

    monkeypatch.setattr(ServerConnector, "connect", fake)
    connect = ["check", "--connect", "--server", "claude_code:workstation:remote", "--json"]
    report = json.loads(CliRunner().invoke(cli.main, connect).stdout)
    assert [entry["name"] for entry in report["source_inventory"]] == ["remote"]
    refused = CliRunner().invoke(cli.main, [*connect, "--running"])
    assert refused.exit_code == 2 and "--connect reviews one server" in " ".join(refused.output.split())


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


def test_redact_mode_aliases_names_in_the_merged_list(home: Path) -> None:
    out = (
        CliRunner()
        .invoke(cli.main, ["check", "--include-discovered", "--running", "--json", "--redact"])
        .output
    )
    inventory = json.loads(out)["source_inventory"]
    names = {entry["name"] for entry in inventory}
    assert len(names) > 1 and all(name.startswith("server-") for name in names - {UNNAMED})


def test_the_hidden_scan_mode_refuses_seen_servers(home: Path) -> None:
    args = ["check", "--include-discovered", "--scan-compatible-sources", "--running"]
    assert CliRunner().invoke(cli.main, args).exit_code == 2


def test_reports_without_sources_are_unchanged_and_old_reports_load() -> None:
    fixture = Path("tests/fixtures/reports/sample_audit_report.json")
    report = AuditReport.model_validate_json(fixture.read_text())
    assert report.source_inventory == []
    assert "source_inventory" not in report.model_dump(mode="json")
    report.source_inventory = merge_sources([], parse_ps_output(PS)[0])
    dumped = report.model_dump(mode="json")
    assert dumped["source_inventory"]
    assert AuditReport.model_validate(dumped).source_inventory


def test_html_shows_the_running_warning(home: Path, tmp_path: Path) -> None:
    html, sarif = tmp_path / "v.html", tmp_path / "v.sarif"
    CliRunner().invoke(
        cli.main, ["check", "--include-discovered", "--running", "--html", str(html), "--sarif", str(sarif)]
    )
    assert "lonely-thing" in html.read_text()
    assert sarif.read_text().strip()
