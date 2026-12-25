"""One server seen in several places prints once; secrets never reach any output; old reports load."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli, sightings
from mcp_audit.models import AuditReport
from mcp_audit.sightings import parse_ps_output
from mcp_audit.source_merge import merge_sources

SECRETS = ("SENTINELARG9", "SENTINELENV9", "SENTINELPASS9", "SENTINELURL9", "SENTINELTOML9")

PS = (
    "  200  300 /usr/bin/node /x/personal-ops/app/dist/src/mcp-server.js --token SENTINELARG9\n"
    "  300    1 /Applications/Codex.app/Contents/Resources/codex app-server\n"
    "  400    1 /usr/bin/node /x/lonely-thing/dist/mcp-server.js\n"
)
CLI_LIST = "personal_ops: /home/u/bin/personal-ops-mcp - ✓ Connected\n"


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    h = tmp_path / "home"
    (h / ".codex").mkdir(parents=True)
    (h / ".codex" / "config.toml").write_text(
        '[mcp_servers.personal_ops]\ncommand = "/y/bin/personal-ops-mcp"\n'
        'args = ["--api-key", "SENTINELARG9", "https://u:SENTINELPASS9@h.example.test/x?token=SENTINELURL9"]\n'
        '[mcp_servers.personal_ops.env]\nAPI_TOKEN = "SENTINELENV9"\n'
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
    entries = [m for m in data["merged"] if m["name"] in {"personal-ops", "personal_ops"}]
    assert len(entries) == 1
    assert {s["kind"] for s in entries[0]["sources"]} == {"claude_code", "codex", "process"}
    assert entries[0]["configured"] and entries[0]["running"]
    text = " ".join(runner.invoke(cli.main, ["inspect", "--include-discovered", "--running"]).output.split())
    block = text.split("Servers by source", 1)[1]
    assert block.count("personal-ops:") + block.count("personal_ops:") == 1


def test_running_server_nobody_configured_is_reported(home: Path, tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    result = CliRunner().invoke(
        cli.main, ["check", "--include-discovered", "--running", "--output-json", str(out), "--details"]
    )
    assert result.exit_code in (0, 1), result.output
    report = json.loads(out.read_text())
    lonely = [m for m in report["source_inventory"] if m["name"] == "lonely-thing"]
    assert lonely and lonely[0]["running"] and not lonely[0]["configured"]
    assert any(w["code"] == "running_not_configured" for w in report["warnings"])
    assert "running, not configured" in " ".join(result.output.split())


def test_merge_keeps_two_unrelated_names_apart() -> None:
    items = parse_ps_output(PS)
    assert len(merge_sources([], items)) == len(items)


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
    assert inventory and all(entry["name"].startswith("server-") for entry in inventory)


def test_reports_without_sources_are_unchanged_and_old_reports_load() -> None:
    fixture = Path("tests/fixtures/reports/sample_audit_report.json")
    report = AuditReport.model_validate_json(fixture.read_text())
    assert report.source_inventory == []
    assert "source_inventory" not in report.model_dump(mode="json")
    report.source_inventory = merge_sources([], parse_ps_output(PS))
    dumped = report.model_dump(mode="json")
    assert dumped["source_inventory"]
    assert AuditReport.model_validate(dumped).source_inventory


def test_merged_list_is_visible_in_html(home: Path, tmp_path: Path) -> None:
    html, sarif = tmp_path / "v.html", tmp_path / "v.sarif"
    CliRunner().invoke(
        cli.main, ["check", "--include-discovered", "--running", "--html", str(html), "--sarif", str(sarif)]
    )
    assert "lonely-thing" in html.read_text()
    assert sarif.read_text().strip()
