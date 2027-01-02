"""Safe review entry points, also used by the legacy scan interceptor."""

from __future__ import annotations

import json
import shutil
import tempfile
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import ParamSpec, TypeVar

import anyio
import click
import yaml
from rich.console import Console

from mcp_audit.artifact_paths import (
    refuse_hard_links,
    refuse_linked_usual_card,
    validate_artifact_paths,
)
from mcp_audit.checkup import generate_card, load_previous, sticker
from mcp_audit.discovery import _SOURCE_DISCOVERERS
from mcp_audit.engine import ScanOptions, connect_refusal, run_scan
from mcp_audit.models import ClientType, ScanWarning
from mcp_audit.observe import OBSERVE_SECONDS_PER_CALL, OBSERVE_STARTUP_SECONDS, observation_supported
from mcp_audit.redaction import one_line_error, one_line_path, report_path
from mcp_audit.report import ReportGenerator
from mcp_audit.review_discovery import ReviewSources, review_sources, server_identity
from mcp_audit.sightings import SightingResult, collect_sightings
from mcp_audit.source_merge import describe, merge_sources
from mcp_audit.source_models import MergedServer, SeenServers
from mcp_audit.terminal_summary import summary_console
from mcp_audit.terminal_text import strip_controls, terminal_safe

P = ParamSpec("P")
T = TypeVar("T")


def _merge_host_args(cli_value: str | None, policy_hosts: list[str]) -> str | None:
    """Merge CLI and policy hosts; downstream parsing normalises and deduplicates."""
    parts = [cli_value] if cli_value else []
    parts.extend(policy_hosts)
    return ",".join(parts) if parts else None


_CLIENT_CHOICES = tuple(
    dict.fromkeys(
        spelling for client in ClientType for spelling in (client.value, client.value.replace("_", "-"))
    )
)


def _parse_client_options(
    ctx: click.Context, param: click.Parameter, values: tuple[str, ...]
) -> tuple[ClientType, ...]:
    del ctx, param
    return tuple(dict.fromkeys(ClientType(value.replace("-", "_")) for value in values))


class _RecoveryError(click.ClickException):
    def __init__(self, message: str, *, exit_code: int = 1) -> None:
        super().__init__(message)
        self.exit_code = exit_code  # type: ignore[misc]  # click declares a ClassVar; per-error codes are intended


def _recovery_error(
    failed: str,
    where: str,
    recovery: str,
    *,
    scanned: bool,
    written: tuple[Path, ...] = (),
    exit_code: int = 1,
) -> _RecoveryError:
    written_state = ", ".join(map(one_line_path, written)) if written else "none"
    return _RecoveryError(
        f"What failed: {failed}\nWhere: {where}\nRecovery: {recovery}\n"
        f"Scanned: {'yes' if scanned else 'no'}\nWritten: {written_state}\nExit code: {exit_code}",
        exit_code=exit_code,
    )


def _validate_destinations(
    outputs: list[tuple[str, Path | None]], inputs: list[Path], *, scanned: bool
) -> None:
    try:
        validate_artifact_paths(outputs, inputs)
        refuse_hard_links(outputs)
    except click.BadParameter as exc:
        raise _recovery_error(
            strip_controls(exc.format_message()),
            "artifact destination validation",
            "choose verifiable destinations separate from inputs and other artifacts",
            scanned=scanned,
            exit_code=2,
        ) from None


def _source_options(command: Callable[P, T]) -> Callable[P, T]:
    for option in (
        click.option(
            "--config",
            type=click.Path(path_type=Path),
            help="Review this explicit file only; parsed as Claude-style config.",
        ),
        click.option(
            "--include-discovered", is_flag=True, help="Also read supported client config locations."
        ),
        click.option(
            "--project", type=click.Path(path_type=Path), help="Select project scope (default: cwd)."
        ),
        click.option(
            "--client",
            "clients",
            multiple=True,
            type=click.Choice(_CLIENT_CHOICES),
            callback=_parse_client_options,
            help="Limit discovery to this client; repeat to select more than one.",
        ),
        click.option(
            "--from-claude-cli",
            is_flag=True,
            help="Also list servers from `claude mcp list`. Runs that program, which may start and "
            "contact servers of Claude Code. What it finds is listed only.",
        ),
        click.option(
            "--running",
            is_flag=True,
            help="Also list running processes that mention MCP (runs ps). Prints a name or a count, never "
            "a command line. List only: never connected.",
        ),
        click.option("--details", is_flag=True, help="Show full findings and source coverage."),
    ):
        command = option(command)
    return command


def _analysis_options(command: Callable[P, T]) -> Callable[P, T]:
    for option in (
        click.option("--inject-check", is_flag=True, help="Check metadata for instruction-shaped text."),
        click.option("--ssrf-check", is_flag=True, help="Flag caller-controlled fetch targets."),
        click.option("--ssrf-allowlist", metavar="HOSTS", help="Comma-separated trusted fixed-target hosts."),
        click.option(
            "--egress-check", is_flag=True, help="Audit outbound destinations; includes SSRF analysis."
        ),
        click.option("--egress-allowlist", metavar="HOSTS", help="Comma-separated trusted egress hosts."),
        click.option(
            "--multi-tenant-hosts", metavar="HOSTS", help="Extra multi-tenant hosts for egress analysis."
        ),
        click.option("--pin-check", is_flag=True, help="Check tool schema drift against stored pins."),
        click.option(
            "--trifecta-check", is_flag=True, help="Detect per-server and fleet toxic-flow exposure."
        ),
        click.option("--shadow-check", is_flag=True, help="Detect cross-server tool-name shadowing."),
        click.option("--escalation-check", is_flag=True, help="Check capability escalation against pins."),
        click.option("--provenance-check", is_flag=True, help="Check launch-config drift against pins."),
        click.option("--integrity-check", is_flag=True, help="Check on-disk launch-artifact hash drift."),
        click.option(
            "--verify-artifacts", is_flag=True, help="Network: verify registry hashes against pins."
        ),
        click.option(
            "--download-artifacts", is_flag=True, help="Network: download and verify package bytes."
        ),
        click.option("--llm-analysis", is_flag=True, help="LLM classification (requires ANTHROPIC_API_KEY)."),
        click.option(
            "--canary-check", is_flag=True, help="Exercise connected explicit-config servers for drift."
        ),
        click.option(
            "--canary-calls",
            default=5,
            type=click.IntRange(1, 100),
            show_default=True,
            help="Maximum benign exercise calls per server.",
        ),
        click.option(
            "--canary-identities",
            type=click.IntRange(1, 2),
            metavar="N",
            help="Canary identities; default 2 for stdio, 1 for HTTP/SSE.",
        ),
        click.option(
            "--canary-safe-tool",
            "canary_safe_tools",
            multiple=True,
            metavar="SERVER/TOOL",
            help="Mark an empty-argument tool safe; destructive hints still veto calls.",
        ),
        click.option(
            "--canary-observe",
            is_flag=True,
            help="macOS, stdio: run canary calls in a write- and network-blocking sandbox and "
            "check read-only hints against what the tools did (MCP055). Confirming repeats "
            "count against --canary-calls; one extra call may be made to confirm an effect "
            "first seen on the last one.",
        ),
        click.option(
            "--timeout",
            default=10,
            show_default=True,
            help="Per-server session budget in seconds; excludes queue wait.",
        ),
        click.option(
            "--max-concurrency",
            default=32,
            type=click.IntRange(min=1),
            show_default=True,
            help="Maximum simultaneous server sessions.",
        ),
        click.option(
            "--connect-project-configs",
            is_flag=True,
            help="Include project-scope servers in --connect-all; --connect selects one identity.",
        ),
        click.option(
            "--connect-sources",
            is_flag=True,
            help="Also connect to Codex servers with --connect-all.",
        ),
        click.option("--skip-connect", is_flag=True, hidden=True),
        click.option("--config-only", is_flag=True, hidden=True),
        click.option("--verbose", is_flag=True, help="Show per-tool permission details."),
        click.option("--redact", is_flag=True, help="Scrub identifiers from JSON, SARIF and HTML artifacts."),
        click.option(
            "--sarif-profile",
            type=click.Choice(["compatibility", "extended"]),
            default="compatibility",
            help="Extended SARIF includes configuration-health findings.",
        ),
    ):
        command = option(command)
    return command


def _seen(result: SightingResult, from_claude_cli: bool, running: bool) -> SeenServers | None:
    if not (from_claude_cli or running):
        return None
    return SeenServers(
        from_claude_cli=result.claude_ran,
        running=running,
        named_servers=len(result.sightings),
        unnamed_processes=result.unnamed_processes,
        folded_processes=result.folded_processes,
        errors=result.errors,
    )


def _all_sources_read(
    sources: ReviewSources, sightings: SightingResult, whole: bool, clients: tuple[ClientType, ...]
) -> bool:
    """False when a server could be in a source that was left out, skipped, broken or cut."""
    skipped = any(status.startswith(("skipped", "not read")) for _, status in sources.paths)
    listed = not any(error.startswith("claude mcp list") for error in sightings.errors)
    return whole and listed and not (clients or skipped or sources.errors or sources.warnings)


def _print_merged(out: Console, merged: list[MergedServer], seen: SeenServers | None, all_read: bool) -> None:
    if merged:
        out.print("Servers by source (one line per name; one name can be two servers):")
    for entry in merged:
        out.print(terminal_safe(f"  {describe(entry)}"))
    if not all_read and any(entry.running and not entry.configured for entry in merged):
        out.print("Some sources were not read, so a running server can be configured there.")
    for note in seen.notes if seen else ():
        out.print(terminal_safe(note))


def _print_sources(out: Console, paths: list[tuple[str, str]]) -> None:
    for path, status in paths:
        out.print(terminal_safe(f"{status}: {report_path(path)}"))
    out.print("No recursive search or config includes.")
    out.print("Project and workstation entries are listed separately; no client precedence is inferred.")


@click.command()
@_source_options
@_analysis_options
@click.option("--connect", is_flag=True, help="Connect only to the explicitly selected server identity.")
@click.option(
    "--connect-all", is_flag=True, help="Connect to the reviewed fleet; project servers require opt-in."
)
@click.option(
    "--server", "server_id", metavar="CLIENT:SCOPE:NAME[@PROFILE]", help="Exact identity from inspect."
)
@click.option("--scan-compatible-sources", is_flag=True, hidden=True)
@click.option("--json", "json_stdout", is_flag=True, help="Emit only AuditReport JSON on stdout.")
@click.option("--output-json", type=click.Path(path_type=Path), help="Write AuditReport JSON to FILE.")
@click.option("--sarif", type=click.Path(path_type=Path), help="Write SARIF to FILE.")
@click.option("--html", type=click.Path(path_type=Path), help="Write offline HTML to FILE.")
@click.option("--card", type=click.Path(path_type=Path), help="Write a local counts-only HTML checkup card.")
@click.option("--names", is_flag=True, help="Opt in to server names on the checkup card only.")
@click.option(
    "--previous", type=click.Path(path_type=Path), help="Compare the card with this local report JSON."
)
@click.option("--show-host", is_flag=True, help="Include the hostname in HTML (hidden by default).")
@click.option("--policy", type=click.Path(path_type=Path), help="Evaluate this explicit local policy.")
@click.option(
    "--pin-file", type=click.Path(path_type=Path), help="Use this pin baseline for detectors and policy."
)
@click.option(
    "--pin-min-sequence",
    type=click.IntRange(min=1),
    help="Require a trusted signed pin manifest at or above this sequence (policy exit 2 on failure).",
)
@click.option(
    "--override-config",
    type=click.Path(path_type=Path),
    help="Permission overrides and ignores YAML (default for discovery: ~/.mcp-audit.yaml).",
)
@click.option(
    "--ignore", "ignore_rules", multiple=True, metavar="MCP0xx", help="Ignore a finding rule for this run."
)
@click.option("--ignore-reason", help="Reason for one-run ignores (required for HIGH findings).")
@click.option("--color", type=click.Choice(["auto", "always", "never"]), default="auto", show_default=True)
@click.option(
    "--max-frame-bytes",
    default=16 * 1024 * 1024,
    type=click.IntRange(min=1),
    show_default=True,
    help="Maximum stdio frame bytes before JSON parsing (ignored with --sdk-stdio-fallback).",
)
@click.option(
    "--max-surface-bytes",
    default=64 * 1024 * 1024,
    type=click.IntRange(min=1),
    show_default=True,
    help="Total serialized listing bytes across surfaces and pages per listing round.",
)
@click.option(
    "--sdk-stdio-fallback",
    is_flag=True,
    help="Temporary SDK stdio reader compatibility mode; disables the frame cap.",
)
def check(
    config: Path | None,
    include_discovered: bool,
    project: Path | None,
    clients: tuple[ClientType, ...],
    from_claude_cli: bool,
    running: bool,
    details: bool,
    connect: bool,
    connect_all: bool,
    server_id: str | None,
    scan_compatible_sources: bool,
    json_stdout: bool,
    output_json: Path | None,
    sarif: Path | None,
    html: Path | None,
    show_host: bool,
    policy: Path | None,
    pin_file: Path | None,
    pin_min_sequence: int | None,
    color: str,
    override_config: Path | None,
    ignore_rules: tuple[str, ...],
    ignore_reason: str | None,
    card: Path | None,
    names: bool,
    previous: Path | None,
    max_frame_bytes: int,
    max_surface_bytes: int,
    sdk_stdio_fallback: bool,
    inject_check: bool,
    ssrf_check: bool,
    ssrf_allowlist: str | None,
    egress_check: bool,
    egress_allowlist: str | None,
    multi_tenant_hosts: str | None,
    pin_check: bool,
    trifecta_check: bool,
    shadow_check: bool,
    escalation_check: bool,
    provenance_check: bool,
    integrity_check: bool,
    verify_artifacts: bool,
    download_artifacts: bool,
    llm_analysis: bool,
    canary_check: bool,
    canary_calls: int,
    canary_identities: int | None,
    canary_safe_tools: tuple[str, ...],
    canary_observe: bool,
    timeout: int,
    max_concurrency: int,
    connect_project_configs: bool,
    connect_sources: bool,
    skip_connect: bool,
    config_only: bool,
    verbose: bool,
    redact: bool,
    sarif_profile: str,
) -> None:
    """Review configs statically; runtime security is not checked by default."""
    if connect_all and (connect or server_id):
        raise click.UsageError("--connect-all cannot be combined with --connect or --server.")
    connecting = connect or connect_all
    if connect_project_configs and not connecting:
        raise click.UsageError("--connect-project-configs requires --connect or --connect-all.")
    if connect_sources and not connecting:
        raise click.UsageError("--connect-sources requires --connect or --connect-all.")
    if scan_compatible_sources and (from_claude_cli or running):
        raise click.UsageError("--scan-compatible-sources cannot list seen servers.")
    if connect and (from_claude_cli or running):
        raise click.UsageError(
            "--connect reviews one server; --from-claude-cli and --running list every server. Run "
            "mcp-audit inspect with them instead."
        )
    if skip_connect and connecting:
        raise click.UsageError("--skip-connect cannot be combined with --connect or --connect-all.")
    if scan_compatible_sources and (
        not include_discovered or config is not None or project is not None or config_only or connecting
    ):
        # Scan appends an explicit file after discovery; check parses it in
        # explicit mode and dedups it against discovered sources. Scan's
        # selection also spans every project scope, so identities omit the
        # project path and a connection selection would be ambiguous.
        raise click.UsageError(
            "--scan-compatible-sources requires --include-discovered and cannot be combined with "
            "--config, --project, --config-only, --connect or --connect-all."
        )
    if scan_compatible_sources and not _SOURCE_DISCOVERERS.keys().isdisjoint(clients):
        raise click.UsageError("--scan-compatible-sources reads only the clients that scan reads.")
    if config_only and (config is None or include_discovered):
        raise click.UsageError(
            "--config-only requires --config and cannot be combined with --include-discovered."
        )
    if canary_check and (not connecting or config is None or include_discovered):
        raise click.UsageError(
            "--canary-check requires --config FILE and --connect --server or --connect-all, "
            "without discovery."
        )
    if canary_observe and not canary_check:
        raise click.UsageError("--canary-observe requires --canary-check.")
    if canary_observe and not observation_supported(True):
        raise click.UsageError(
            "--canary-observe needs macOS with /usr/bin/sandbox-exec; refusing to run the canary unsandboxed."
        )
    if canary_observe and timeout < OBSERVE_SECONDS_PER_CALL * canary_calls + OBSERVE_STARTUP_SECONDS:
        click.echo(
            f"Warning: --canary-observe adds about {OBSERVE_SECONDS_PER_CALL}s per canary call; "
            f"--timeout {timeout} may run out and drop static analysis. Consider "
            f"--timeout {OBSERVE_SECONDS_PER_CALL * canary_calls + OBSERVE_STARTUP_SECONDS} or more.",
            err=True,
        )
    if connect and not server_id:
        raise _recovery_error(
            "--connect requires a selected server identity",
            "command options",
            "run mcp-audit inspect, then pass --connect --server CLIENT:SCOPE:NAME",
            scanned=False,
        )
    if server_id and not connect:
        raise _recovery_error(
            "--server requires --connect",
            "command options",
            "run mcp-audit check --connect --server CLIENT:SCOPE:NAME",
            scanned=False,
        )
    if (names or previous is not None) and card is None:
        raise _recovery_error(
            "--names and --previous require --card",
            "command options",
            "add --card FILE or remove --names and --previous",
            scanned=False,
            exit_code=2,
        )
    out = summary_console(color=color, stderr=json_stdout)
    scanned = False
    written: list[Path] = []
    stage = "input validation"
    try:
        from mcp_audit.overrides import OverrideApplier, OverrideConfig, load_override_config
        from mcp_audit.suppressions import apply_suppressions, validate_ignore_rule

        for rule in ignore_rules:
            validate_ignore_rule(rule)
        ignore_path = override_config
        if ignore_path is None and (config is None or include_discovered):
            ignore_path = Path.home() / ".mcp-audit.yaml"
        try:
            override_applier = OverrideApplier(
                load_override_config(ignore_path) if ignore_path is not None else OverrideConfig()
            )
        except (OSError, ValueError, RecursionError, yaml.YAMLError) as exc:
            raise _recovery_error(
                f"cannot load finding overrides ({type(exc).__name__})",
                "finding override file",
                "check the selected override file or use --override-config /dev/null",
                scanned=False,
            ) from None
        stage = "config discovery and parsing"
        sources = review_sources(
            config, include_discovered, project, clients, scan_compatible=scan_compatible_sources
        )
        sightings = collect_sightings(from_claude_cli=from_claude_cli, running=running)
        previous_report = load_previous(previous)
        policy_config = None
        if policy:
            from mcp_audit.policy import load_policy

            try:
                policy_config = load_policy(policy)
            except (OSError, ValueError, yaml.YAMLError) as exc:
                raise _recovery_error(
                    f"cannot load policy ({type(exc).__name__})",
                    "policy file",
                    "check the policy file and rerun mcp-audit check --policy FILE",
                    scanned=False,
                ) from None
        if pin_min_sequence is not None:
            from dataclasses import replace

            from mcp_audit.policy import PolicyConfig

            policy_config = replace(
                policy_config or PolicyConfig(),
                pin_min_sequence=max(pin_min_sequence, policy_config.pin_min_sequence or 0)
                if policy_config
                else pin_min_sequence,
            )
        policy_requires_pins = policy_config is not None and bool(
            policy_config.required_pin_servers
            or policy_config.pin_min_sequence is not None
            or policy_config.fail_on_pin_integrity
            or any(rule.require_pin for rule in policy_config.server_rules.values())
        )
        if pin_file is None and (
            pin_check
            or escalation_check
            or provenance_check
            or integrity_check
            or canary_check
            or verify_artifacts
            or download_artifacts
            or policy_requires_pins
        ):
            from mcp_audit.pinning import DEFAULT_PIN_PATH

            pin_file = DEFAULT_PIN_PATH
        # Also places without a config: one can be created there while the scan runs.
        inputs = [Path(path) for path, _ in sources.paths]
        outputs = [("--output-json", output_json), ("--sarif", sarif), ("--html", html), ("--card", card)]
        if ignore_path is not None:
            inputs.append(ignore_path)
        if policy is not None:
            inputs.append(policy)
        if pin_file is not None:
            inputs.append(pin_file)
        if previous is not None:
            inputs.append(previous)
        _validate_destinations(outputs, inputs, scanned=False)
        servers = sources.servers
        seen = _seen(sightings, from_claude_cli, running)
        if connect:
            selected = [server for server in servers if server_identity(server) == server_id]
            # Another client's broken file, or another server's rejected entry, does not concern this one.
            if len(selected) != 1 or any(
                error.client == selected[0].client and error.concerns(selected[0].name)
                for error in sources.errors
            ):
                raise ValueError(
                    "Selection must match exactly one server with no config diagnostics for it or for a "
                    "whole file of its client. Use inspect."
                )
            refusal = connect_refusal(selected[0])
            if refusal:
                unread = [w.message for w in sources.warnings if w.code == "codex_config_not_read"]
                raise ValueError(" ".join([f"Cannot connect to {server_id}: {refusal}", *unread]))
            servers = selected
            out.print(
                terminal_safe(f"Connecting to {server_id} from {one_line_path(servers[0].config_path)}.")
            )
        elif connect_all:
            out.print("Connecting to the reviewed fleet; project servers require --connect-project-configs.")
        if connecting:
            out.print(
                "Configured code may execute and access the network. "
                "Auditor read-only intent is not a sandbox."
            )
        # After --connect this holds the selected server only.
        whole = config is None or include_discovered
        all_read = _all_sources_read(sources, sightings, whole, clients)
        listed = not scan_compatible_sources and (whole or seen is not None)  # one file is one source
        merged = merge_sources(servers, sightings.sightings, complete=all_read) if listed else []
        scan_options = ScanOptions(
            skip_connect=not connecting,
            timeout=timeout,
            max_concurrency=max_concurrency,
            pin_file=pin_file,
            ssrf_check=ssrf_check,
            ssrf_allowlist=ssrf_allowlist,
            egress_check=egress_check,
            egress_allowlist=_merge_host_args(
                egress_allowlist, policy_config.egress_allowlist if policy_config else []
            ),
            multi_tenant_hosts=_merge_host_args(
                multi_tenant_hosts, policy_config.multi_tenant_hosts if policy_config else []
            ),
            egress_server_allowlists=(
                {
                    name: rule.egress_allowlist
                    for name, rule in policy_config.server_rules.items()
                    if rule.egress_allowlist
                }
                if policy_config
                else None
            ),
            pin_check=pin_check,
            escalation_check=escalation_check,
            provenance_check=provenance_check,
            integrity_check=integrity_check,
            verify_artifacts=verify_artifacts,
            download_artifacts=download_artifacts,
            llm_analysis=llm_analysis,
            canary_check=canary_check,
            canary_calls=canary_calls,
            canary_identities=canary_identities,
            canary_safe_tools=canary_safe_tools,
            canary_observe=canary_observe,
            max_frame_bytes=max_frame_bytes,
            max_surface_bytes=max_surface_bytes,
            sdk_stdio_fallback=sdk_stdio_fallback,
            connect_project_configs=connecting and (connect or connect_project_configs),
            connect_sources=connecting and (connect or connect_sources),
            config_only=config is not None and not include_discovered,
            inject_check=inject_check or (card is not None and connecting),
            trifecta_check=trifecta_check or (card is not None and connecting),
            shadow_check=shadow_check or (card is not None and connecting),
        )
        operation = partial(
            run_scan,
            scan_options,
            servers=servers,
            parse_errors=sources.errors,
            override_applier=override_applier,
            _allow_sharding=True,
        )
        stage = "scan"
        report = anyio.run(operation)
        report.warnings.extend(sources.warnings)
        config_health = report.coverage.get("config_health")
        if sources.warnings and config_health and config_health.state == "complete":
            config_health.state, config_health.reason = "partial", "a config file was not read"
        report.seen_servers = seen
        report.source_inventory = merged
        if not any(status.startswith("checked:") for _, status in sources.paths):
            report.warnings.append(
                ScanWarning(
                    code="no_sources_reviewed",
                    message="No config sources were reviewed. Select --config FILE or --project PATH "
                    "to review the intended sources; an empty run does not establish a clean review.",
                    check="config_health",
                )
            )
        report.warnings.sort(
            key=lambda warning: (tuple(sorted(warning.servers)), warning.code, warning.message)
        )
        scanned = True
        stage = "report post-processing"
        apply_suppressions(report, cli_rules=ignore_rules, cli_reason=ignore_reason)
        from mcp_audit._cli_policy import apply_cli_policy

        selected_pin_store = None
        if policy_requires_pins:
            from mcp_audit.pinning import PinStore

            selected_pin_store = PinStore(path=pin_file)
        apply_cli_policy(report, scan_options, policy_config, pin_store=selected_pin_store)
        safe_report = report.redacted()
        for warning in safe_report.warnings:
            if warning.code == "review_source_skipped":
                click.echo(str(terminal_safe(warning.message)), err=True)
        out_report = (
            report._redacted_copy(safe_report.model_dump(mode="json"), identifiers=True)
            if redact
            else safe_report
        )
        renderer = ReportGenerator(out)
        # Files stream from the safe model; only stdout serializes a full dump.
        payload = json.dumps(out_report.model_dump(mode="json"), indent=2) if json_stdout else None
        if not json_stdout:
            stage = "terminal rendering"
            # safe_report is this report's redaction; never redact the fleet twice.
            _print_merged(out, safe_report.source_inventory, safe_report.seen_servers, all_read)
            renderer._render_redacted_terminal(
                safe_report,
                verbose=verbose or details,
                details=details,
                explicit_config=config is not None and not include_discovered,
            )
            if details:
                for warning in safe_report.warnings:
                    out.print(terminal_safe(warning.message))
                _print_sources(out, sources.paths)
        # The scan can take minutes, so look again right before writing.
        _validate_destinations(outputs, inputs, scanned=True)
        if output_json:
            stage = "--output-json destination"
            with tempfile.SpooledTemporaryFile(max_size=1024 * 1024, mode="w+", encoding="ascii") as staged:
                renderer._stage_redacted_json(out_report, staged)
                with output_json.open("w", encoding="utf-8") as destination:
                    shutil.copyfileobj(staged, destination)
            written.append(output_json)
        if sarif:
            stage = "--sarif destination"
            from mcp_audit.sarif import SarifGenerator

            sarif.write_text(
                json.dumps(
                    SarifGenerator().generate(out_report, profile=sarif_profile, scanned=report), indent=2
                ),
                encoding="utf-8",
            )
            written.append(sarif)
        if html:
            stage = "--html destination"
            from mcp_audit.htmlreport import HtmlReportGenerator

            # Encode first: a text that cannot be encoded must not empty an existing report.
            html.write_bytes(HtmlReportGenerator().generate(out_report, show_host=show_host).encode())
            written.append(html)
        if card is not None:
            stage = "--card destination"
            card.write_bytes(generate_card(report, names=names, previous=previous_report).encode())
            written.append(card)
            stage = "terminal rendering"
            out.print(terminal_safe(sticker(report)))
        stage = "output summary"
        for path in (output_json, sarif, html, card):
            if path is not None:
                out.print(terminal_safe(f"Wrote {one_line_path(path)}"))
        if json_stdout:
            click.echo(payload)
        if report.policy_result is not None and not report.policy_result.passed:
            raise click.exceptions.Exit(2)
    except (OSError, ValueError) as exc:
        raise _recovery_error(
            one_line_error(exc, config),
            stage,
            "check the named input or output path, then rerun mcp-audit check",
            scanned=scanned,
            written=tuple(written),
        ) from None


@click.command()
@_source_options
@click.option("--card", type=click.Path(path_type=Path), default=Path("checkup.html"), show_default=True)
@click.option(
    "--names", is_flag=True, help="Include redacted server names; no other identifiers or evidence."
)
@click.option(
    "--previous", type=click.Path(path_type=Path), help="Explicit local report JSON for comparison."
)
@click.option("--json", "json_stdout", is_flag=True, help="Emit only AuditReport JSON on stdout.")
@click.option("--output-json", type=click.Path(path_type=Path), help="Write AuditReport JSON to FILE.")
@click.option("--connect", is_flag=True, help="Connect only to the selected server identity, as with check.")
@click.option("--server", "server_id", metavar="CLIENT:SCOPE:NAME")
@click.option("--override-config", type=click.Path(path_type=Path))
@click.pass_context
def checkup(
    ctx: click.Context,
    config: Path | None,
    include_discovered: bool,
    project: Path | None,
    clients: tuple[ClientType, ...],
    from_claude_cli: bool,
    running: bool,
    details: bool,
    card: Path,
    names: bool,
    previous: Path | None,
    connect: bool,
    server_id: str | None,
    override_config: Path | None,
    json_stdout: bool,
    output_json: Path | None,
) -> None:
    """Write a local shareable HTML card; static Preview unless explicitly connected."""
    refuse_linked_usual_card(card)
    ctx.invoke(
        check,
        config=config,
        include_discovered=include_discovered,
        project=project,
        clients=clients,
        from_claude_cli=from_claude_cli,
        running=running,
        details=details,
        card=card,
        names=names,
        previous=previous,
        connect=connect,
        server_id=server_id,
        override_config=override_config,
        json_stdout=json_stdout,
        output_json=output_json,
    )


@click.command()
@_source_options
@click.option("--json", "json_stdout", is_flag=True, help="Emit source identities as JSON on stdout.")
@click.option(
    "--output-json", type=click.Path(path_type=Path), help="Write source identities as JSON to FILE."
)
def inspect(
    config: Path | None,
    include_discovered: bool,
    project: Path | None,
    clients: tuple[ClientType, ...],
    from_claude_cli: bool,
    running: bool,
    details: bool,
    json_stdout: bool,
    output_json: Path | None,
) -> None:
    """List server identities, sources and discovery coverage without connecting."""
    try:
        sources = review_sources(config, include_discovered, project, clients)
        sightings = collect_sightings(from_claude_cli=from_claude_cli, running=running)
        seen = _seen(sightings, from_claude_cli, running)
        whole = config is None or include_discovered
        all_read = _all_sources_read(sources, sightings, whole, clients)
        listed = whole or seen is not None  # one file is one source
        merged = merge_sources(sources.servers, sightings.sightings, complete=all_read) if listed else []
    except (OSError, ValueError) as exc:
        raise _recovery_error(
            one_line_error(exc, config),
            "config discovery and parsing",
            "check the selected config path, then rerun mcp-audit inspect",
            scanned=False,
        ) from None
    out = Console(stderr=json_stdout)
    payload = json.dumps(
        {
            "servers": [
                {
                    "identity": server_identity(server),
                    "source": server.source_label,
                    "config_path": report_path(server.config_path),
                    "always_on": server.profile is None,
                    "profile": server.profile,
                    "enabled": server.enabled,
                }
                for server in sources.servers
            ],
            "sources": [{"path": report_path(path), "status": status} for path, status in sources.paths],
            "diagnostics": len(sources.errors),
            **(
                {
                    "sightings": [item.model_dump(mode="json") for item in sightings.sightings],
                    "unnamed_processes": sightings.unnamed_processes,
                    "folded_processes": sightings.folded_processes,
                    "sighting_errors": sightings.errors,
                }
                if from_claude_cli or running
                else {}
            ),
            "merged": [entry.model_dump(mode="json") for entry in merged],
        },
        indent=2,
    )
    if output_json is not None:
        try:
            validate_artifact_paths(
                [("--output-json", output_json)],
                [Path(path) for path, status in sources.paths if status != "absent"],
            )
            refuse_hard_links([("--output-json", output_json)])
        except click.BadParameter as exc:
            raise _recovery_error(
                strip_controls(exc.format_message()),
                "--output-json destination",
                "choose a verifiable destination separate from the reviewed config files",
                scanned=True,
                exit_code=2,
            ) from None
        try:
            output_json.write_text(payload, encoding="utf-8")
        except OSError as exc:
            raise _recovery_error(
                f"cannot write JSON output ({type(exc).__name__})",
                "--output-json destination",
                "choose a writable --output-json FILE path and rerun mcp-audit inspect",
                scanned=True,
            ) from None
        out.print(terminal_safe(f"Wrote {one_line_path(output_json)}"))
    if json_stdout:
        click.echo(payload)
        return
    if not sources.servers:
        what = "configured MCP servers" if merged else "MCP servers"
        out.print(f"No {what} found. Try mcp-audit demo or mcp-audit check --config ./mcp.json.")
    if sources.errors:
        out.print("PARTIAL: config diagnostics or skipped sources reduce coverage.")
    for server in sources.servers:
        notes = ""
        if server.profile:
            notes += f" | not always on (profile {server.profile})"
        if server.enabled is False:
            notes += " | disabled"
        out.print(
            terminal_safe(
                f"{server_identity(server)} | source: {server.source_label} | "
                f"{report_path(server.config_path)}{notes}"
            )
        )
        if details:
            out.print(
                terminal_safe(
                    f"Transport: {server.transport.value}; credential keys: "
                    f"{', '.join(server.env_keys + server.headers_keys) or 'none'}"
                )
            )
    _print_merged(out, merged, seen, all_read)
    _print_sources(out, sources.paths)


@click.command()
@click.pass_context
def demo(ctx: click.Context) -> None:
    """Review the bundled examples/sandbox synthetic fixture, config-only."""
    ctx.invoke(check, config=Path(__file__).parent / "fixtures" / "demo-mcp-config.json")
    click.echo("Demo: bundled examples/sandbox synthetic fixture; config-only, no discovery or connections.")
