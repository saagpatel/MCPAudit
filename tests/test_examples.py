"""Tests for checked-in example files."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from mcp_audit.models import AuditReport

CI_EXAMPLES = sorted(Path("examples/ci").glob("*.yml"))
DOCS_REFERENCING_ADOPTION_EXAMPLES = [
    Path("README.md"),
    Path("docs/ADOPTION-GUIDE.md"),
    Path("maintainers/GOLDEN-ROLLOUT.md"),
    Path("maintainers/PIN-MAINTENANCE.md"),
]
CONSUMER_EXAMPLES = sorted(
    path
    for path in Path("examples/consumers").iterdir()
    if path.name in {"dashboard_summary.py", "parse-report.mjs", "parse_report.py"}
)
MAINTENANCE_EXAMPLES = sorted(Path("examples/maintenance").glob("*.sh"))
POLICY_EXAMPLES = sorted(Path("examples/policies").glob("*.yaml"))
LAUNCH_PREFLIGHT_SCRIPT = Path("scripts/launch_preflight.py")
PROMPT_RESOURCE_REPORT = Path("tests/fixtures/reports/prompt_resource_report.json")
CONFIG_ONLY_REPORT = Path("tests/fixtures/reports/config_only_report.json")
DASHBOARD_STATUS_REPORT = Path("tests/fixtures/reports/dashboard_status_report.json")
FIELD_REPORTS = sorted(Path("tests/fixtures/reports/field").glob("*.json"))
LEGACY_REPORTS = sorted(Path("tests/fixtures/reports/legacy").glob("*.json"))
CONSUMER_CONTRACT_REPORTS = [
    CONFIG_ONLY_REPORT,
    DASHBOARD_STATUS_REPORT,
    PROMPT_RESOURCE_REPORT,
    *FIELD_REPORTS,
    *LEGACY_REPORTS,
]
SCHEMA_PATH = Path("examples/schemas/audit-report.schema.json")
MCP_TRUST_PACKET = Path("docs/MCP-TRUST-PACKET.md")
LAUNCH_POSTS = Path("launch-posts.md")
CONFIG_ONLY_SCAN_ASSET = Path("docs/assets/mcp-audit-config-only-scan.png")
HERO_SCAN_GIF = Path("docs/assets/hero-scan.gif")
CI_SARIF_ASSET = Path("docs/assets/ci-sarif.png")
HTML_REPORT_ASSET = Path("docs/assets/html-report.png")
POLICY_GATE_GIF = Path("docs/assets/policy-gate.gif")
POLICY_GATE_TAPE = Path("docs/assets/policy-gate.tape")
POLICY_GATE_DEMO_SCRIPT = Path("docs/assets/policy-gate-demo.sh")
LAUNCH_CONTROL_CARD = Path("maintainers/LAUNCH-CONTROL-CARD.md")
LAUNCH_DAY_RUNBOOK = Path("maintainers/LAUNCH-DAY-RUNBOOK.md")
LAUNCH_RESPONSE_PLAYBOOK = Path("maintainers/LAUNCH-RESPONSE-PLAYBOOK.md")
HERO_DEMO_CONFIG = Path("docs/assets/hero-demo-config.json")
HERO_TAPE = Path("docs/assets/hero.tape")


def test_ci_examples_are_valid_yaml() -> None:
    assert CI_EXAMPLES
    for example_path in CI_EXAMPLES:
        parsed = yaml.safe_load(example_path.read_text())
        assert isinstance(parsed, dict)
        assert parsed.get("jobs")


def test_ci_examples_install_published_package() -> None:
    for example_path in CI_EXAMPLES:
        text = example_path.read_text()
        assert ("mcp-audits" in text and "mcp-audit check" in text) or "saagpatel/MCPAudit@" in text


def test_ci_cli_examples_use_check_grammar() -> None:
    for example_path in CI_EXAMPLES:
        text = example_path.read_text()
        assert "mcp-audit scan" not in text
        assert "--json PATH" not in text
        assert "--json mcp-audit-" not in text


def test_check_grammar_docs_use_current_command() -> None:
    assert "uv run --locked mcp-audit check" in Path("Makefile").read_text()
    assert "uv run mcp-audit scan" not in Path("Makefile").read_text()
    assert "mcp-audit check --config ./fixture.json" in Path("docs/guides/ci.md").read_text()
    assert "uv run mcp-audit check" in Path("AGENTS.md").read_text()
    assert "uv run mcp-audit scan" not in Path("AGENTS.md").read_text()
    assert "mcp-audit scan" not in Path("README.md").read_text()


def test_ci_examples_install_uv_before_uvx() -> None:
    for example_path in CI_EXAMPLES:
        parsed = yaml.safe_load(example_path.read_text())
        steps = parsed["jobs"][next(iter(parsed["jobs"]))]["steps"]
        step_text = json.dumps(steps)

        if "uvx" in step_text:
            setup_uv_index = next(
                index for index, step in enumerate(steps) if "astral-sh/setup-uv" in json.dumps(step)
            )
            first_uvx_index = next(index for index, step in enumerate(steps) if "uvx" in json.dumps(step))
            assert setup_uv_index < first_uvx_index


def test_ci_examples_default_to_config_only_adoption() -> None:
    for example_path in CI_EXAMPLES:
        text = example_path.read_text()
        assert "--skip-connect" in text or 'skip-connect: "true"' in text


def test_ci_examples_keep_reports_when_gates_fail() -> None:
    for example_path in CI_EXAMPLES:
        parsed = yaml.safe_load(example_path.read_text())
        steps = parsed["jobs"][next(iter(parsed["jobs"]))]["steps"]
        step_text = json.dumps(steps)
        assert "upload-artifact" in step_text or "upload-sarif" in step_text

        if "--policy" in step_text:
            assert "always()" in step_text


def test_adoption_docs_reference_current_examples() -> None:
    combined_docs = "\n".join(path.read_text() for path in DOCS_REFERENCING_ADOPTION_EXAMPLES)
    required_paths = [
        "examples/ci/config-health-policy.yml",
        "examples/ci/forge-then-audit.yml",
        "examples/ci/generic-json-policy.yml",
        "examples/ci/github-code-scanning.yml",
        "examples/ci/pin-stale-review.yml",
        "examples/consumers/",
        "examples/policies/",
    ]

    for required_path in required_paths:
        assert required_path in combined_docs


def test_mcp_trust_packet_is_discoverable_and_safe() -> None:
    readme = Path("README.md").read_text()
    packet = MCP_TRUST_PACKET.read_text()

    assert "docs/MCP-TRUST-PACKET.md" in readme
    assert "uvx --from fastmcp-builder==0.3.4 mcpforge init" in packet
    assert "uvx --from mcp-audits==3.0.0 mcp-audit check" in packet
    assert "examples/ci/forge-then-audit.yml" in packet
    assert "It has been smoke-checked" in packet
    assert "mcp-audit scan" not in packet
    # Every command that mentions MCPAudit, whole. None of them starts or contacts a server;
    # a new or changed one has to be added here on purpose.
    blocks = "\n".join(re.findall(r"^```.*?\n(.*?)^```", packet, re.DOTALL | re.MULTILINE))
    lines = [" ".join(line.split()) for line in blocks.replace("\\\n", " ").splitlines()]
    check = "uvx --from mcp-audits==3.0.0 mcp-audit check --config"
    assert [line for line in lines if re.search(r"mcp-audits?\b", line)] == [
        f'{check} "$tmpdir/trust-packet-demo/config.json" --output-json "$tmpdir/mcp-audit-config.json" '
        '--sarif "$tmpdir/mcp-audit-config.sarif" --html "$tmpdir/mcp-audit-config.html" --redact',
        f'{check} "$tmpdir/trust-packet-http/config.json" --output-json "$tmpdir/mcp-audit-http.json" '
        "--redact",
        f'{check} "$tmpdir/csv-summary-server/config.json" --output-json "$tmpdir/csv-summary-audit.json" '
        "--redact",
        "python3 -m pip install --upgrade mcp-audits",
        "mcp-audit --version",
        "mcp-audit check --include-discovered --output-json mcp-audit-field-report.json --redact",
    ]
    assert "--redact" in packet
    assert "maintainers/FIELD-REPORTS.md#minimal-public-example" in packet
    assert "`remote_endpoint` config-health finding" in packet
    assert "Do not include:" in packet
    assert "bridge-db` only as local operating-state infrastructure" in packet
    assert "SARIF proves the report is machine-ingestable" in packet


def test_strict_policy_example_exits_two() -> None:
    # Resolve the console script beside this interpreter so a global install
    # on PATH cannot shadow the environment under test.
    bin_dir = Path(sys.executable).parent
    command = next(
        (path for path in (bin_dir / "mcp-audit", bin_dir / "mcp-audit.exe") if path.is_file()), None
    )
    assert command is not None
    result = subprocess.run(
        [
            command,
            "check",
            "--config",
            "examples/configs/popular-public-servers.json",
            "--config-only",
            "--skip-connect",
            "--override-config",
            "/dev/null",
            "--policy",
            "examples/policies/ci-strict.yaml",
        ],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 2
    assert "Policy Gate: FAILED" in result.stdout


def test_stale_pin_review_examples_are_read_only() -> None:
    ci_text = Path("examples/ci/pin-stale-review.yml").read_text()
    script_text = Path("examples/maintenance/stale-pin-review.sh").read_text()
    assert "mcp-audit pin --stale --json" in ci_text
    assert "mcp-audit pin --stale --json" in script_text
    assert "mcp-audit pin --clear-stale --json" in ci_text
    assert "mcp-audit pin --clear-stale --apply" not in ci_text
    assert "mcp-audit pin --clear-stale --json" in script_text
    assert "mcp-audit pin --clear <server>" in script_text


def test_maintenance_shell_examples_parse() -> None:
    assert MAINTENANCE_EXAMPLES
    for example_path in MAINTENANCE_EXAMPLES:
        subprocess.run(["bash", "-n", str(example_path)], check=True)


def test_policy_pack_readme_mentions_each_policy() -> None:
    readme = Path("examples/policies/README.md").read_text()
    assert POLICY_EXAMPLES
    for policy_path in POLICY_EXAMPLES:
        assert policy_path.name in readme


def test_generated_json_schema_matches_current_report_model() -> None:
    expected = json.loads(SCHEMA_PATH.read_text())
    assert expected == AuditReport.model_json_schema()


def test_python_consumer_example_parses_prompt_resource_report() -> None:
    result = subprocess.run(
        [sys.executable, "examples/consumers/parse_report.py", str(PROMPT_RESOURCE_REPORT)],
        check=True,
        capture_output=True,
        text=True,
    )
    rows = json.loads(result.stdout)
    assert rows[0]["server"] == "knowledge"
    assert rows[0]["tool_risk"] == 0.0
    assert rows[0]["non_tool_risk"] > 0.0
    assert rows[0]["capability_findings"] == 2
    assert rows[0]["injection_findings"] == 1
    assert {"target_type": "prompt", "target_name": "review_code", "kind": "injection"} in rows[0][
        "non_tool_targets"
    ]


def test_python_consumer_example_parses_config_health() -> None:
    result = subprocess.run(
        [sys.executable, "examples/consumers/parse_report.py", str(CONFIG_ONLY_REPORT)],
        check=True,
        capture_output=True,
        text=True,
    )
    rows = json.loads(result.stdout)
    assert rows[0]["server"] == "remote-api"
    assert rows[0]["config_health_findings"] == 1
    assert rows[0]["config_health_by_severity"] == {"medium": 1}
    assert rows[0]["config_health_types"] == ["remote_endpoint"]


def test_dashboard_consumer_example_parses_config_health() -> None:
    result = subprocess.run(
        [sys.executable, "examples/consumers/dashboard_summary.py", str(CONFIG_ONLY_REPORT)],
        check=True,
        capture_output=True,
        text=True,
    )
    summary = json.loads(result.stdout)
    assert summary["servers_discovered"] == 1
    assert summary["status_counts"] == {"skipped": 1}
    assert summary["policy_failure_count"] == 0
    assert summary["max_tool_risk"] == 4.0
    assert summary["config_health"] == {"medium": 1}
    assert summary["attention"][0]["server"] == "remote-api"
    assert summary["attention"][0]["reasons"] == ["config_health"]
    assert summary["servers"][0]["server"] == "remote-api"
    assert summary["servers"][0]["config_health"] == {"medium": 1}


def test_dashboard_consumer_example_parses_status_report() -> None:
    AuditReport.model_validate_json(DASHBOARD_STATUS_REPORT.read_text())
    result = subprocess.run(
        [sys.executable, "examples/consumers/dashboard_summary.py", str(DASHBOARD_STATUS_REPORT)],
        check=True,
        capture_output=True,
        text=True,
    )
    summary = json.loads(result.stdout)
    servers = {server["server"]: server for server in summary["servers"]}

    assert summary["servers_discovered"] == 3
    assert summary["servers_failed"] == 1
    assert summary["status_counts"] == {"skipped": 1, "connected": 1, "failed": 1}
    assert summary["policy_passed"] is False
    assert summary["policy_failure_count"] == 2
    assert summary["max_tool_risk"] == 8.0
    assert summary["max_non_tool_risk"] == 5.95
    assert summary["config_health"] == {"medium": 1}
    assert {row["server"] for row in summary["attention"]} == {"remote-api", "knowledge", "shell"}
    assert servers["remote-api"]["config_health"] == {"medium": 1}
    assert servers["knowledge"]["non_tool_risk"] == 5.95
    assert servers["knowledge"]["policy_failures"] == 1
    assert servers["shell"]["status"] == "failed"
    assert servers["shell"]["tool_risk"] == 8.0
    assert servers["shell"]["policy_failures"] == 1


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_node_consumer_example_parses_prompt_resource_report() -> None:
    result = subprocess.run(
        ["node", "examples/consumers/parse-report.mjs", str(PROMPT_RESOURCE_REPORT)],
        check=True,
        capture_output=True,
        text=True,
    )
    rows = json.loads(result.stdout)
    assert rows[0]["server"] == "knowledge"
    assert rows[0]["non_tool_risk"] > 0.0
    assert any(target["target_type"] == "resource" for target in rows[0]["non_tool_targets"])


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_node_consumer_example_parses_config_health() -> None:
    result = subprocess.run(
        ["node", "examples/consumers/parse-report.mjs", str(CONFIG_ONLY_REPORT)],
        check=True,
        capture_output=True,
        text=True,
    )
    rows = json.loads(result.stdout)
    assert rows[0]["server"] == "remote-api"
    assert rows[0]["config_health_findings"] == 1
    assert rows[0]["config_health_by_severity"] == {"medium": 1}
    assert rows[0]["config_health_types"] == ["remote_endpoint"]


def test_consumer_contract_reports_parse_with_python_and_dashboard_examples() -> None:
    assert FIELD_REPORTS
    for report_path in CONSUMER_CONTRACT_REPORTS:
        report = AuditReport.model_validate_json(report_path.read_text())
        rows = _run_python_consumer(report_path)
        dashboard = _run_dashboard_consumer(report_path)

        assert len(rows) == len(report.audits)
        assert dashboard["servers_discovered"] == report.servers_discovered
        assert sum(dashboard["status_counts"].values()) == len(report.audits)
        assert all("tool_risk" in row for row in rows)
        assert all("non_tool_risk" in row for row in rows)
        assert all("config_health_findings" in row for row in rows)


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_node_consumer_contract_matches_python_consumer() -> None:
    assert FIELD_REPORTS
    for report_path in CONSUMER_CONTRACT_REPORTS:
        assert _run_node_consumer(report_path) == _run_python_consumer(report_path)


def test_consumer_examples_are_documented() -> None:
    readme = Path("examples/consumers/README.md").read_text()
    assert CONSUMER_EXAMPLES
    for example_path in CONSUMER_EXAMPLES:
        assert example_path.name in readme


def test_golden_rollout_doc_is_linked_and_staged() -> None:
    rollout = Path("maintainers/GOLDEN-ROLLOUT.md").read_text()
    readme = Path("README.md").read_text()
    adoption = Path("docs/ADOPTION-GUIDE.md").read_text()

    assert "mcp-audit check --include-discovered --output-json" in rollout
    assert "mcp-audit check --include-discovered --connect-all --inject-check" in rollout
    assert "mcp-audit scan" not in rollout
    assert "mcp-audit pin" in rollout
    assert "--policy examples/policies/balanced-team-ci.yaml" in rollout
    assert "maintainers/" in readme
    assert "maintainers/GOLDEN-ROLLOUT.md" in adoption


def test_evidence_intake_doc_tracks_next_milestone() -> None:
    readme = Path("README.md").read_text()
    roadmap = Path("maintainers/ROADMAP-NEXT.md").read_text()
    intake = Path("archive/1.5-EVIDENCE-INTAKE.md").read_text()
    decision = Path("archive/1.5-RELEASE-DECISION.md").read_text()
    beta_evidence = Path("maintainers/BETA-READINESS-EVIDENCE.md").read_text()
    field_reports = Path("maintainers/FIELD-REPORTS.md").read_text()

    assert "archive/" in readme
    assert "archive/1.5-EVIDENCE-INTAKE.md" in roadmap
    assert "archive/1.5-RELEASE-DECISION.md" in roadmap
    assert "maintainers/BETA-READINESS-EVIDENCE.md" in roadmap
    assert "maintainers/FIELD-REPORTS.md" in roadmap
    assert "https://github.com/saagpatel/MCPAudit/milestone/1" in intake
    assert "https://github.com/saagpatel/MCPAudit/milestone/2" in beta_evidence
    assert "https://github.com/saagpatel/MCPAudit/milestone/3" in field_reports
    assert "ship `1.5.0` as adoption hardening, not beta" in decision
    assert "Ship `1.5.1` as polish instead of `1.6.0`" in beta_evidence
    assert "Ship `1.5.2` as polish instead of `1.6.0`" in field_reports
    for issue_number in ("66", "67", "68", "69"):
        assert f"https://github.com/saagpatel/MCPAudit/issues/{issue_number}" in intake
    for issue_number in ("77", "78", "79", "80"):
        assert f"https://github.com/saagpatel/MCPAudit/issues/{issue_number}" in field_reports


def _run_python_consumer(report_path: Path) -> list[dict[str, Any]]:
    result = subprocess.run(
        [sys.executable, "examples/consumers/parse_report.py", str(report_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    parsed = json.loads(result.stdout)
    assert isinstance(parsed, list)
    return parsed


def _run_node_consumer(report_path: Path) -> list[dict[str, Any]]:
    result = subprocess.run(
        ["node", "examples/consumers/parse-report.mjs", str(report_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    parsed = json.loads(result.stdout)
    assert isinstance(parsed, list)
    return parsed


def _run_dashboard_consumer(report_path: Path) -> dict[str, Any]:
    result = subprocess.run(
        [sys.executable, "examples/consumers/dashboard_summary.py", str(report_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    parsed = json.loads(result.stdout)
    assert isinstance(parsed, dict)
    return parsed
