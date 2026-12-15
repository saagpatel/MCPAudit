"""Cross-format privacy and no-execution checks for explicit synthetic configs."""

from __future__ import annotations

import json
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from mcp_audit import check_cli, cli, engine, review_discovery
from mcp_audit.connector import ServerConnector
from mcp_audit.discovery import _DISCOVERERS
from mcp_audit.models import AuditReport
from mcp_audit.otel import export_report
from tests.test_otel import RecordingTracer


def test_static_reports_discard_credential_values_without_connecting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    forbidden_calls: list[str] = []
    reports: list[AuditReport] = []
    original_scan = engine.run_scan

    async def capture_scan(*args: Any, **kwargs: Any) -> AuditReport:
        report = await original_scan(*args, **kwargs)
        reports.append(report.model_copy(deep=True))
        return report

    def forbidden(*args: object, **kwargs: object) -> None:
        forbidden_calls.append("forbidden discovery, launch or connection")
        raise AssertionError("static review must not discover, launch or connect")

    monkeypatch.setattr(check_cli, "run_scan", capture_scan)
    monkeypatch.setattr(review_discovery, "_DISCOVERERS", dict.fromkeys(_DISCOVERERS, forbidden))
    monkeypatch.setattr(engine, "discover_all_configs", forbidden)
    monkeypatch.setattr(ServerConnector, "connect", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(Path, "home", forbidden)

    env_value = "synthetic-env-value-7c8d"
    header_value = "synthetic-header-value-4e9f"
    config = tmp_path / "selected.json"
    config.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "local-fixture": {
                        "command": "never-launch-fixture",
                        "env": {"FIXTURE_TOKEN": env_value},
                    },
                    "remote-fixture": {
                        "url": "https://fixture.example.invalid/mcp",
                        "headers": {"Authorization": header_value},
                    },
                }
            }
        )
    )
    paths = {ext: tmp_path / f"report.{ext}" for ext in ("json", "sarif", "html")}
    result = CliRunner().invoke(
        cli.main,
        [
            "check",
            "--config",
            str(config),
            "--config-only",
            "--skip-connect",
            "--override-config",
            "/dev/null",
            "--json",
            "--output-json",
            str(paths["json"]),
            "--sarif",
            str(paths["sarif"]),
            "--html",
            str(paths["html"]),
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload == json.loads(paths["json"].read_text())
    assert payload["servers_discovered"] == 2
    terminal = CliRunner().invoke(
        cli.main,
        [
            "check",
            "--config",
            str(config),
            "--config-only",
            "--skip-connect",
            "--override-config",
            "/dev/null",
            "--verbose",
        ],
    )
    assert forbidden_calls == []
    assert terminal.exit_code == 0, terminal.output
    for output in (
        result.stdout,
        result.stderr,
        terminal.stdout,
        terminal.stderr,
        *(path.read_text() for path in paths.values()),
    ):
        assert env_value not in output
        assert header_value not in output

    tracer = RecordingTracer()
    assert len(reports) == 2
    for report in reports:
        export_report(report, tracer=tracer)
    assert tracer.spans
    exported = repr([(span.name, span.attributes, span.events) for span in tracer.spans])
    assert env_value not in exported
    assert header_value not in exported
