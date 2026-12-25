"""MCP server — expose mcp-audit as an MCP server for Claude Desktop integration."""

from __future__ import annotations

import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Annotated, Any

import anyio
import click
from mcp.types import CallToolResult, TextContent
from pydantic import BaseModel
from rich.console import Console

from mcp_audit.discovery import ConfigParseError, discover_all_configs
from mcp_audit.discovery._config import may_hide_servers
from mcp_audit.engine import ScanOptions, run_scan
from mcp_audit.models import AuditReport, ScanWarning, ServerConfig
from mcp_audit.redaction import one_line_path, redact_text
from mcp_audit.report import error_console as _error_console
from mcp_audit.terminal_text import TerminalSafeLogFilter, terminal_safe

logger = logging.getLogger(__name__)
logger.addFilter(TerminalSafeLogFilter())

_console = Console()

# Claude Desktop config paths
_CLAUDE_DESKTOP_CONFIG_PATHS = [
    Path.home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
    Path.home() / ".config" / "Claude" / "claude_desktop_config.json",  # Linux
]
# Claude Code config path
_CLAUDE_CODE_CONFIG_PATH = Path.home() / ".claude.json"

_MCP_AUDIT_SERVER_ENTRY: dict[str, Any] = {
    "command": "mcp-audit",
    "args": ["serve"],
}


def _install_to_config(config_path: Path, server_name: str = "mcp-audit") -> bool:
    """Add mcp-audit server entry to a JSON config file. Returns True on success."""
    if not config_path.exists():
        _console.print(terminal_safe(f"Config file not found: {config_path}"), style="yellow")
        return False

    try:
        target_path = config_path.resolve(strict=True)
        raw: Any = json.loads(target_path.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        _error_console.print(terminal_safe(f"Could not read {config_path}: {exc}"), style="red")
        return False

    if not isinstance(raw, dict):
        _error_console.print(terminal_safe(f"Unexpected config format in {config_path}"), style="red")
        return False

    mcp_servers: dict[str, Any] = raw.setdefault("mcpServers", {})
    if server_name in mcp_servers:
        _console.print(terminal_safe(f"{server_name} already registered in {config_path}"), style="yellow")
        return True

    mcp_servers[server_name] = _MCP_AUDIT_SERVER_ENTRY
    temporary_path: Path | None = None
    try:
        mode = target_path.stat().st_mode & 0o777
        descriptor, temporary_name = tempfile.mkstemp(prefix=f".{target_path.name}.", dir=target_path.parent)
        temporary_path = Path(temporary_name)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(raw, indent=2))
            handle.flush()
            os.fsync(handle.fileno())
        temporary_path.chmod(mode)
        os.replace(temporary_path, target_path)
        _console.print(terminal_safe(f"Registered {server_name} in {config_path}"), style="green")
        return True
    except OSError as exc:
        _error_console.print(terminal_safe(f"Could not write {config_path}: {exc}"), style="red")
        return False
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


async def _scan(
    options: ScanOptions,
    *,
    servers: list[ServerConfig] | None = None,
    static_note: str | None = None,
) -> AuditReport:
    """Run the scan engine with the user's override file loaded.

    Forward an explicit server list unchanged so the engine skips discovery.
    Deliberately passes no console: engine progress/warnings stay silent so
    nothing can leak onto stdout, which carries the MCP stdio protocol frames.
    """
    from mcp_audit.overrides import OverrideApplier, load_override_config

    applier = OverrideApplier(load_override_config())
    report = await run_scan(options, servers=servers, override_applier=applier)
    if options.skip_connect and static_note is not None:
        warning = ScanWarning(
            code="static_result",
            check="connection",
            message=(
                f"Static result: no server was started or contacted. {static_note} "
                "Pass connect=true to enable live probing of workstation-scope servers, "
                "which can start configured stdio programs or contact configured endpoints."
            ),
        )
        warnings = sorted(
            [*report.warnings, warning],
            key=lambda item: (tuple(sorted(item.servers)), item.code, item.message),
        )
        return report.model_copy(update={"warnings": warnings})
    return report


def _warnings(report: AuditReport) -> list[ScanWarning]:
    """The scan's coverage warnings, and one for each config or entry that was not audited."""
    unread = ("config_parse_failure", "malformed_server_entry", "duplicate_config_key")
    return report.warnings + [
        ScanWarning(
            code="config_not_audited",
            message=(f"Entry '{name}' is left out: " if name else "")
            + finding.summary.replace(path, one_line_path(path)),
            check="config_health",
            servers=[name] if name else [],
        )
        for finding in report.config_health_findings
        if finding.finding_type in unread and may_hide_servers(finding.finding_type, finding.details[0])
        for name, path in [(finding.server_name, finding.config_paths[0])]
    ]


def _findings_payload(report: AuditReport, findings: list[dict[str, Any]]) -> str:
    """Wrap a findings list with the scan's coverage warnings.

    ``warnings`` is what lets a caller distinguish "checked, clean" (empty
    findings, empty warnings) from "check skipped" (empty findings plus a
    warning naming the missing baseline/credential and its remediation).
    """
    return json.dumps(
        {"findings": findings, "warnings": [w.model_dump() for w in _warnings(report)]},
        indent=2,
    )


class _ListToolPayload(BaseModel):
    result: str
    warnings: list[ScanWarning]


def _list_payload(report: AuditReport, entries: list[dict[str, object]]) -> CallToolResult:
    """Keep the legacy JSON list and expose warnings even when that list is empty."""
    payload = _ListToolPayload(result=json.dumps(entries, indent=2), warnings=_warnings(report))
    return CallToolResult(
        content=[
            TextContent(type="text", text=payload.result),
            TextContent(
                type="text", text=json.dumps({"warnings": payload.model_dump()["warnings"]}, indent=2)
            ),
        ],
        structured_content=payload.model_dump(),
    )


def _build_mcp_server() -> Any:
    """Build and return the MCPServer instance with all tools registered."""
    from mcp.server import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError

    app: Any = MCPServer(
        name="mcp-audit",
        instructions=(
            "Audit all locally configured MCP servers for permission risks, "
            "prompt injection threats, and schema drift."
        ),
    )

    @app.tool()  # type: ignore[untyped-decorator]
    async def scan_mcp_servers(skip_connect: bool = False, connect: bool = False) -> str:
        """Run a full audit of all discovered MCP servers. Returns JSON report.

        Reach: static by default; it reads configuration and connects to no server.
        Pass connect=true to connect to discovered workstation-scope servers, which can
        start configured local programs or contact configured endpoints. Project-scope
        entries are never connected and are reported as `project_config_not_connected`
        warnings. skip_connect=true always disables connections, even with connect=true.
        """
        report = await _scan(ScanOptions(skip_connect=skip_connect or not connect))
        report = report.redacted()
        return report.model_dump_json(indent=2)

    @app.tool()  # type: ignore[untyped-decorator]
    async def get_high_risk_servers(connect: bool = False) -> Annotated[CallToolResult, _ListToolPayload]:
        """Return servers with composite risk score ≥ 7.0 as a JSON list of name/score objects.

        Reach: static by default. Pass connect=true to connect to discovered workstation-scope
        servers, which can start configured stdio programs or contact configured endpoints.
        Project-scope entries are never connected and are reported as `project_config_not_connected` warnings.

        Coverage warnings, including project_config_not_connected, are in
        structuredContent.warnings and a second text block alongside the list.
        """
        report = await _scan(
            ScanOptions(skip_connect=not connect),
            static_note="Risk scores use configuration and overrides without live tool metadata.",
        )
        report = report.redacted()
        high_risk: list[dict[str, object]] = [
            {"name": a.server.name, "score": a.risk_score.composite if a.risk_score else 0.0}
            for a in report.audits
            if a.risk_score is not None and a.risk_score.composite >= 7.0
        ]
        return _list_payload(report, high_risk)

    @app.tool()  # type: ignore[untyped-decorator]
    async def check_server(name: str, connect: bool = False) -> str:
        """Audit one uniquely named server, including its pin check. Returns JSON audit result.

        Reach: static by default. Pass connect=true to connect to the named workstation-scope
        server, which can start its configured stdio program or contact its configured endpoint.
        A project-scope entry is never connected and is reported as a `project_config_not_connected` warning.
        A withheld pin baseline (`pin_baseline_withheld`) appears as partial coverage in
        `warnings`, not as a tool failure.
        """
        parse_errors: list[ConfigParseError] = []
        servers = discover_all_configs(None, parse_errors)
        unread = [error for error in parse_errors if may_hide_servers(error.finding_type, error.reason)]
        if unread:
            named = "; ".join(f"{one_line_path(error.path)}: {redact_text(error.reason)}" for error in unread)
            raise ToolError(
                f"Cannot resolve server '{name}': discovery is incomplete "
                f"({len(unread)} config parse error(s)): {named}"
            )

        matches = [server for server in servers if server.name == name]
        if not matches:
            raise ToolError(f"Server '{name}' not found")
        if len(matches) != 1:
            raise ToolError(
                f"Server '{name}' is ambiguous: {len(matches)} discovered entries share this name"
            )

        report = await _scan(
            ScanOptions(skip_connect=not connect, pin_check=True),
            servers=[matches[0]],
            static_note="Tool metadata and pin drift checks that need a live tool listing are omitted.",
        )
        report = report.redacted()
        payload = report.audits[0].model_dump(mode="json")
        payload["warnings"] = [warning.model_dump() for warning in report.warnings]
        return json.dumps(payload, indent=2)

    @app.tool()  # type: ignore[untyped-decorator]
    async def get_injection_findings(connect: bool = False) -> str:
        """Return all prompt injection findings across all servers. Returns JSON `{findings, warnings}`.

        Reach: static by default. Pass connect=true to connect to discovered workstation-scope
        servers, which can start configured stdio programs or contact configured endpoints.
        Project-scope entries are never connected and are reported as `project_config_not_connected` warnings.
        """
        report = await _scan(
            ScanOptions(skip_connect=not connect, inject_check=True),
            static_note="Injection findings require live tool, prompt, or resource metadata.",
        )
        report = report.redacted()
        all_findings = []
        for audit in report.audits:
            for f in audit.injection_findings:
                all_findings.append(
                    {
                        "server": audit.server.name,
                        "tool": f.tool_name,
                        "severity": f.severity,
                        "pattern": f.pattern_name,
                        "instruction_pattern": f.instruction_pattern,
                        "hunt_targets": f.hunt_targets,
                        "field_path": f.field_path,
                        "description": f.description,
                        "matched_text": f.matched_text,
                    }
                )
        return _findings_payload(report, all_findings)

    @app.tool()  # type: ignore[untyped-decorator]
    async def get_ssrf_findings(connect: bool = False) -> str:
        """Return all SSRF findings across all servers. Returns JSON `{findings, warnings}`.

        Reach: static by default. Pass connect=true to connect to discovered workstation-scope
        servers, which can start configured stdio programs or contact configured endpoints.
        Project-scope entries are never connected and are reported as `project_config_not_connected` warnings.
        """
        report = await _scan(
            ScanOptions(skip_connect=not connect, ssrf_check=True),
            static_note="SSRF findings require live tool or resource metadata.",
        )
        report = report.redacted()
        all_findings = []
        for audit in report.audits:
            for f in audit.ssrf_findings:
                all_findings.append(
                    {
                        "server": audit.server.name,
                        "target": f.target_name,
                        "target_type": f.target_type.value,
                        "severity": f.severity.value,
                        "pattern": f.pattern_name,
                        "description": f.description,
                        "evidence": f.evidence,
                    }
                )
        return _findings_payload(report, all_findings)

    @app.tool()  # type: ignore[untyped-decorator]
    async def get_trifecta_findings(connect: bool = False) -> str:
        """Return per-server and fleet-level lethal-trifecta findings. Returns JSON `{findings, warnings}`.

        Reach: static by default. Pass connect=true to connect to discovered workstation-scope
        servers, which can start configured stdio programs or contact configured endpoints.
        Project-scope entries are never connected and are reported as `project_config_not_connected` warnings.
        """
        report = await _scan(
            ScanOptions(skip_connect=not connect, trifecta_check=True),
            static_note="Trifecta findings require live tool or resource metadata.",
        )
        report = report.redacted()
        all_findings = []
        for audit in report.audits:
            for f in audit.trifecta_findings:
                all_findings.append(
                    {
                        "scope": "server",
                        "server": audit.server.name,
                        "severity": f.severity.value,
                        "rule_id": f.rule_id,
                        "leg1_contributors": f.leg1_contributors,
                        "leg2_contributors": f.leg2_contributors,
                        "leg3_contributors": f.leg3_contributors,
                        "description": f.description,
                    }
                )
        for f in report.fleet_trifecta_findings:
            all_findings.append(
                {
                    "scope": "fleet",
                    "server": "",
                    "severity": f.severity.value,
                    "rule_id": f.rule_id,
                    "leg1_contributors": f.leg1_contributors,
                    "leg2_contributors": f.leg2_contributors,
                    "leg3_contributors": f.leg3_contributors,
                    "description": f.description,
                }
            )
        return _findings_payload(report, all_findings)

    @app.tool()  # type: ignore[untyped-decorator]
    async def get_shadowing_findings(connect: bool = False) -> str:
        """Return all cross-server tool-name shadowing findings. Returns JSON `{findings, warnings}`.

        Reach: static by default. Pass connect=true to connect to discovered workstation-scope
        servers, which can start configured stdio programs or contact configured endpoints.
        Project-scope entries are never connected and are reported as `project_config_not_connected` warnings.
        """
        report = await _scan(
            ScanOptions(skip_connect=not connect, shadow_check=True),
            static_note="Shadowing findings require live tool listings.",
        )
        report = report.redacted()
        all_findings = []
        for f in report.shadowing_findings:
            all_findings.append(
                {
                    "kind": f.kind.value,
                    "severity": f.severity.value,
                    "rule_id": f.rule_id,
                    "canonical_name": f.name,
                    "collisions": f.collisions,
                    "description": f.description,
                }
            )
        return _findings_payload(report, all_findings)

    @app.tool()  # type: ignore[untyped-decorator]
    async def get_escalation_findings(connect: bool = False) -> str:
        """Return capability-escalation findings vs the pin baseline. Returns JSON `{findings, warnings}`.

        Reach: static by default. Pass connect=true to connect to discovered workstation-scope
        servers, which can start configured stdio programs or contact configured endpoints.
        Project-scope entries are never connected and are reported as `project_config_not_connected` warnings.

        Requires a pin baseline (run `mcp-audit pin` first); without pins `findings` is
        empty and `warnings` carries a `pin_baseline_missing` entry explaining why.
        A withheld pin baseline (`pin_baseline_withheld`) appears as partial coverage in
        `warnings`, not as a tool failure.
        """
        report = await _scan(
            ScanOptions(skip_connect=not connect, escalation_check=True),
            static_note="Capability-escalation findings require a live tool listing and a pin baseline.",
        )
        report = report.redacted()
        all_findings = []
        for audit in report.audits:
            for f in audit.escalation_findings:
                all_findings.append(
                    {
                        "server": audit.server.name,
                        "tool_name": f.tool_name,
                        "kind": f.kind.value,
                        "severity": f.severity.value,
                        "rule_id": f.rule_id,
                        "gained_categories": [c.value for c in f.gained_categories],
                        "gained_patterns": f.gained_patterns,
                        "annotation_changes": f.annotation_changes,
                        "description": f.description,
                    }
                )
        return _findings_payload(report, all_findings)

    @app.tool()  # type: ignore[untyped-decorator]
    async def get_provenance_findings(connect: bool = False) -> str:
        """Return launch-config provenance drift vs the pin baseline. Returns JSON `{findings, warnings}`.

        Reach: static by default. Pass connect=true to connect to discovered workstation-scope
        servers, which can start configured stdio programs or contact configured endpoints.
        Project-scope entries are never connected and are reported as `project_config_not_connected` warnings.

        Requires a pin baseline with a config snapshot (run `mcp-audit pin` first); without one
        `findings` is empty and `warnings` carries a `pin_baseline_missing` or
        `pin_baseline_stale` entry explaining why.
        A withheld pin baseline (`pin_baseline_withheld`) appears as partial coverage in
        `warnings`, not as a tool failure.
        """
        report = await _scan(
            ScanOptions(skip_connect=not connect, provenance_check=True),
        )
        report = report.redacted()
        all_findings = []
        for audit in report.audits:
            for f in audit.provenance_findings:
                all_findings.append(
                    {
                        "server": audit.server.name,
                        "kind": f.kind.value,
                        "severity": f.severity.value,
                        "rule_id": f.rule_id,
                        "baseline": f.baseline,
                        "current": f.current,
                        "gained_flags": f.gained_flags,
                        "description": f.description,
                    }
                )
        return _findings_payload(report, all_findings)

    @app.tool()  # type: ignore[untyped-decorator]
    async def get_integrity_findings() -> str:
        """Return launch-artifact integrity drift vs the pin baseline. Returns JSON `{findings, warnings}`.

        Reach: static and offline; connects to no MCP server and only hashes on-disk bytes.

        Requires a pin baseline that captured artifact hashes (run `mcp-audit pin` first); without
        one `findings` is empty and `warnings` explains why.
        A withheld pin baseline (`pin_baseline_withheld`) appears as partial coverage in
        `warnings`, not as a tool failure.
        """
        # Integrity is purely offline (re-hashing on-disk artifacts vs the pin
        # store), so skip spawning/connecting to servers entirely.
        report = await _scan(ScanOptions(skip_connect=True, integrity_check=True))
        report = report.redacted()
        all_findings = []
        for audit in report.audits:
            for f in audit.integrity_findings:
                all_findings.append(
                    {
                        "server": audit.server.name,
                        "kind": f.kind.value,
                        "severity": f.severity.value,
                        "rule_id": f.rule_id,
                        "artifact_path": f.artifact_path,
                        "baseline_hash": f.baseline_hash,
                        "current_hash": f.current_hash,
                        "description": f.description,
                    }
                )
        return _findings_payload(report, all_findings)

    @app.tool()  # type: ignore[untyped-decorator]
    async def get_package_verify_findings() -> str:
        """Return registry package-hash drift vs the pin baseline. Returns JSON `{findings, warnings}`.

        Reach: static toward MCP servers (connects to none); NETWORK: contacts the npm/PyPI
        package registries only.

        Requires a pin baseline captured with `mcp-audit pin --verify-artifacts`; without one
        `findings` is empty and `warnings` explains why.
        A withheld pin baseline (`pin_baseline_withheld`) appears as partial coverage in
        `warnings`, not as a tool failure.
        """
        report = await _scan(ScanOptions(skip_connect=True, verify_artifacts=True))
        report = report.redacted()
        all_findings = []
        for audit in report.audits:
            for f in audit.package_verify_findings:
                all_findings.append(
                    {
                        "server": audit.server.name,
                        "kind": f.kind.value,
                        "severity": f.severity.value,
                        "rule_id": f.rule_id,
                        "ecosystem": f.ecosystem,
                        "package": f.package,
                        "version": f.version,
                        "baseline_hash": f.baseline_hash,
                        "current_hash": f.current_hash,
                        "description": f.description,
                    }
                )
        return _findings_payload(report, all_findings)

    @app.tool()  # type: ignore[untyped-decorator]
    async def get_artifact_verify_findings() -> str:
        """Return byte-level artifact drift vs the pin baseline. Returns JSON `{findings, warnings}`.

        Reach: static toward MCP servers (connects to none); NETWORK: downloads artifact bytes
        from the npm/PyPI package registries only and hashes them.

        Requires a pin baseline captured with `mcp-audit pin --download-artifacts`; without one
        `findings` is empty and `warnings` explains why.
        A withheld pin baseline (`pin_baseline_withheld`) appears as partial coverage in
        `warnings`, not as a tool failure.
        """
        report = await _scan(ScanOptions(skip_connect=True, download_artifacts=True))
        report = report.redacted()
        all_findings = []
        for audit in report.audits:
            for f in audit.artifact_verify_findings:
                all_findings.append(
                    {
                        "server": audit.server.name,
                        "kind": f.kind.value,
                        "severity": f.severity.value,
                        "rule_id": f.rule_id,
                        "ecosystem": f.ecosystem,
                        "package": f.package,
                        "version": f.version,
                        "baseline_hash": f.baseline_hash,
                        "current_hash": f.current_hash,
                        "description": f.description,
                    }
                )
        return _findings_payload(report, all_findings)

    @app.tool()  # type: ignore[untyped-decorator]
    async def list_discovered_servers() -> Annotated[CallToolResult, _ListToolPayload]:
        """Return names and clients of discovered servers as a JSON list, with coverage warnings.

        Reach: static; reads configuration and connects to no server.

        Warnings are in structuredContent.warnings and a second text block alongside the list.
        """
        errors: list[ConfigParseError] = []
        servers = discover_all_configs(None, errors)
        report = await run_scan(ScanOptions(skip_connect=True), servers=servers, parse_errors=errors)
        report = report.redacted()
        return _list_payload(
            report,
            [
                {
                    "name": a.server.name,
                    "client": a.server.client.value,
                    "transport": a.server.transport.value,
                }
                for a in report.audits
            ],
        )

    return app


@click.command("serve")
@click.option(
    "--install",
    is_flag=True,
    default=False,
    help="Register mcp-audit in Claude Desktop/Code config.",
)
def serve_command(install: bool) -> None:
    """Expose mcp-audit as an MCP server for Claude Desktop / Claude Code integration."""
    if install:
        _do_install()
        return
    anyio.run(_serve)


def _do_install() -> None:
    """Write mcp-audit server entry to detected config files.

    Exit contract: 0 when no config exists (manual hint printed) or every
    found config was updated; 1 when any found config could not be updated —
    a found-but-unusable config must never masquerade as "not found".
    """
    found = 0
    succeeded = 0
    for config_path in [*_CLAUDE_DESKTOP_CONFIG_PATHS, _CLAUDE_CODE_CONFIG_PATH]:
        if not config_path.exists():
            continue
        found += 1
        if _install_to_config(config_path):
            succeeded += 1

    if found == 0:
        _console.print("[yellow]No Claude config files found. Add manually:[/yellow]")
        _console.print(
            '  Add to your claude_desktop_config.json or .claude.json under "mcpServers":\n'
            '  "mcp-audit": {"command": "mcp-audit", "args": ["serve"]}'
        )
        return
    if succeeded < found:
        # Per-file error text already printed by _install_to_config.
        raise SystemExit(1)


async def _serve() -> None:
    app = _build_mcp_server()
    import sys as _sys

    _sys.stderr.write("mcp-audit MCP server starting on stdio...\n")
    await app.run_stdio_async()
