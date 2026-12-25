"""CLI adapter for pin creation, review, and cleanup commands."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

if TYPE_CHECKING:
    from mcp_audit.overrides import OverrideApplier
    from mcp_audit.pinning import PinStore
    from mcp_audit.pkgverify import ArtifactCapture, ArtifactVerifier, PackageVerifier

import anyio
import click
from rich.console import Console
from rich.text import Text

from mcp_audit.canonical import compact_json_bytes
from mcp_audit.confighealth import duplicate_server_config_counts
from mcp_audit.discovery import ConfigParseError, discover_all_configs
from mcp_audit.engine import ScanOptions, run_scan
from mcp_audit.models import (
    AuditReport,
    DriftFinding,
    DriftStatus,
    EscalationFinding,
    ProtocolObservation,
    ProvenanceFinding,
    ServerAudit,
    ServerConfig,
)
from mcp_audit.redaction import one_line, redact_data, redact_url
from mcp_audit.report import error_console
from mcp_audit.terminal_text import strip_controls, terminal_safe

console = Console()

_UNSEEN_CONFIGS_NOTE = (
    "Note: a server can be listed as stale only because its config was not read: one pinned with "
    "--config FILE (add the same --config again), or one in a project file such as .mcp.json of "
    "another folder."
)
_MAX_NAME_BYTES = 1_000  # of a server name that `pin` accepts
_MAX_ARGUMENT_BYTES = 100_000  # Linux takes no single argument over 128 KiB
_LEGACY_V1_NOTE = (
    "Legacy v1 baseline is not compared: every current tool is shown as new, as for a "
    "first pin. Review the full surface with `mcp-audit pin --refresh SERVER`, then apply "
    "with `mcp-audit pin --refresh SERVER --apply` to replace it with a v2 baseline."
)
_MIXED_V1_NOTE = (
    "Schema v1 tool rows in this baseline are not compared and count as uncovered: tools "
    "with a v1 row are shown as new with their full current surface. Review them, then apply "
    "with `mcp-audit pin --refresh SERVER --apply`, which drops the v1 rows."
)
_UNSIGNED_V2_MIGRATION_NOTE = (
    "Compared against an unverified unsigned v2 baseline. Review the current tools and launch config; "
    "--apply replaces this entry with a fresh signed baseline using a trusted signing key. "
    "Run `mcp-audit pin keygen` if you do not have one."
)


# Longest rendered value per surface field in a terminal refresh preview.
_SURFACE_FIELD_LIMIT = 400


def _error(exc: Exception) -> click.ClickException:
    return click.ClickException(one_line(str(exc)))


class _PinServerOptions(TypedDict, total=False):
    redact_args: bool
    protocol: ProtocolObservation
    migrate_unsigned_v2: bool


# ---------------------------------------------------------------------------
# pin subcommand
# ---------------------------------------------------------------------------


@click.group("pin", invoke_without_command=True)
@click.pass_context
@click.option("--server", "server_name", default=None, help="Pin only this server by name.")
@click.option("--clear", "clear_server", default=None, metavar="NAME", help="Remove pins for a server.")
@click.option(
    "--clear-stale",
    "clear_stale",
    is_flag=True,
    default=False,
    help="List stale pins like --stale. Changes nothing; remove each with --clear NAME.",
)
@click.option("--status", is_flag=True, default=False, help="Show pin coverage summary.")
@click.option(
    "--stale",
    "stale",
    is_flag=True,
    default=False,
    help="Show pinned servers no longer found in MCP client configs, and how to remove one.",
)
@click.option(
    "--refresh",
    "refresh_server",
    default=None,
    metavar="NAME",
    help="Review pin drift for one server, including unsigned v2 migration to a signed baseline.",
)
@click.option(
    "--apply",
    "apply_refresh",
    is_flag=True,
    default=False,
    help="Write a reviewed --refresh baseline.",
)
@click.option(
    "--json",
    "json_status",
    is_flag=True,
    default=False,
    help="Emit pin status or refresh review as JSON.",
)
@click.option(
    "--pin-file",
    "pin_file",
    default=None,
    metavar="PATH",
    help="Override default pin file location.",
)
@click.option(
    "--verify-artifacts",
    is_flag=True,
    default=False,
    help="Network: also capture npm/PyPI registry package hashes into the baseline (for scan --verify-artifacts).",  # noqa: E501
)
@click.option(
    "--download-artifacts",
    is_flag=True,
    default=False,
    help="Network: also download artifact bytes and capture their byte-hash into the baseline (for scan --download-artifacts).",  # noqa: E501
)
@click.option(
    "--no-redact-args",
    is_flag=True,
    default=False,
    help="Store raw launch arguments, including secrets, in the pin file.",
)
@click.option("--unsigned", is_flag=True, default=False, help="Explicitly write pins without signatures.")
@click.option(
    "--signing-key",
    envvar="MCP_AUDIT_PIN_KEY",
    default=None,
    metavar="PATH",
    help="Signing key path (or MCP_AUDIT_PIN_KEY); CI can verify with public keys only.",
)
@click.option("--config", "extra_config", default=None, metavar="PATH", help="Use an additional MCP config.")
@click.option(
    "--config-only",
    is_flag=True,
    default=False,
    help="Use only --config and do not discover workstation MCP configs.",
)
def pin_command(
    ctx: click.Context,
    server_name: str | None,
    clear_server: str | None,
    clear_stale: bool,
    status: bool,
    stale: bool,
    refresh_server: str | None,
    apply_refresh: bool,
    json_status: bool,
    pin_file: str | None,
    verify_artifacts: bool,
    download_artifacts: bool,
    no_redact_args: bool,
    unsigned: bool,
    signing_key: str | None,
    extra_config: str | None,
    config_only: bool,
) -> None:
    """Pin tool schemas for drift detection on subsequent scans."""
    if clear_stale and apply_refresh:
        raise click.ClickException(
            "--clear-stale only lists pins and no longer deletes them: it cannot know for certain which pins "
            "nobody needs. No pins were changed. Remove each one by name: mcp-audit pin --clear NAME. "
            "Without --apply it lists the stale pins. Deleting them together may come back when it can be "
            "made safe."
        )
    for option, path in (
        ("--pin-file", pin_file),
        ("--signing-key", signing_key),
        ("--config", extra_config),
    ):
        if path == "":  # an unset shell variable must not mean the default file
            raise click.UsageError(f"{option} needs a path, not an empty text.")
    if config_only and not extra_config:
        raise click.UsageError("--config-only requires --config.")

    if ctx.invoked_subcommand is not None:
        names = (server_name, clear_server, refresh_server)
        if clear_stale or status or stale or apply_refresh or any(name is not None for name in names):
            raise click.UsageError("Pin actions cannot be combined with a pin subcommand.")
        if unsigned:
            raise click.UsageError("--unsigned applies only to pin writes, not key-management commands.")
        if ctx.invoked_subcommand == "rotate-key":
            from mcp_audit.pinning import DEFAULT_PIN_PATH, PinStore

            ctx.obj = PinStore(
                path=Path(pin_file) if pin_file else DEFAULT_PIN_PATH,
                signing_key=Path(signing_key) if signing_key else None,
                unsigned=unsigned,
            )
        return

    from mcp_audit.pin_signing import PinSigningError
    from mcp_audit.pinning import DEFAULT_PIN_PATH, PinFileError, PinStore

    store_path = Path(pin_file) if pin_file else DEFAULT_PIN_PATH
    if signing_key is None and not unsigned:
        store = PinStore(path=store_path)
    else:
        store = PinStore(
            path=store_path,
            signing_key=Path(signing_key) if signing_key else None,
            unsigned=unsigned,
        )

    if json_status and not (status or stale or clear_stale or refresh_server is not None):
        raise click.ClickException(
            "--json can only be used with --status, --stale, --clear-stale, or --refresh."
        )

    # An empty text is a name that a config can hold, so only None means "not given".
    names = (server_name, clear_server, refresh_server)
    if sum(name is not None for name in names) + clear_stale + status + stale > 1:
        raise click.ClickException(
            "--server, --clear, --clear-stale, --status, --stale, and --refresh are mutually exclusive."
        )

    if apply_refresh and refresh_server is None:
        raise click.ClickException("--apply can only be used with --refresh.")

    try:
        if clear_server is not None:
            store.remove_server(clear_server)
            console.print(terminal_safe(f"Removed pins for server '{clear_server}'."), style="green")
            return

        if status:
            _render_pin_status(store, json_status)
            return

        if stale or clear_stale:
            _render_pin_stale(store, json_status, extra_config, config_only, clear_stale)
            return

        if refresh_server is not None:
            refresh_args = (
                refresh_server,
                store,
                apply_refresh,
                json_status,
                verify_artifacts,
                download_artifacts,
                not no_redact_args,
            )
            if extra_config is not None or config_only:
                anyio.run(_run_pin_refresh, *refresh_args, extra_config, config_only)
            else:
                anyio.run(_run_pin_refresh, *refresh_args)
            return

        # Pin servers
        run_args = (
            server_name,
            store,
            verify_artifacts,
            download_artifacts,
            not no_redact_args,
        )
        if extra_config is not None or config_only:
            anyio.run(_run_pin, *run_args, extra_config, config_only)
        else:
            anyio.run(_run_pin, *run_args)
    except PinFileError as exc:
        # Mutations refuse to write through an unparseable pin file — wiping a
        # repairable baseline is worse than failing loudly.
        error_console.print(terminal_safe(f"{exc}. Fix or remove the file, then re-run."), style="red")
        raise SystemExit(1) from exc
    except PinSigningError as exc:
        error_console.print(terminal_safe(str(exc)), style="red")
        raise SystemExit(1) from exc


@pin_command.command("keygen")
def pin_keygen() -> None:
    """Create a local Ed25519 signing key and trust its public key."""
    from mcp_audit.pin_signing import PinSigningError, generate_keypair

    try:
        generated = generate_keypair()
    except (OSError, ValueError, PinSigningError) as exc:
        raise _error(exc) from exc
    click.echo(f"Created signing key {generated.kid}.")
    click.echo(f"Public key: {generated.public_key}")


@pin_command.command("rotate-key")
@click.option("--grace-days", type=click.IntRange(min=0, max=3650), default=30, show_default=True)
@click.option(
    "--resign", is_flag=True, help="Re-sign existing pins with the current key without rotating it."
)
@click.pass_obj
def pin_rotate_key(store: object, grace_days: int, resign: bool) -> None:
    """Rotate the signing key and retain the previous key for a grace period."""
    from mcp_audit.pin_signing import PinSigningError
    from mcp_audit.pinning import PinStore as PS

    try:
        if not isinstance(store, PS):
            raise click.ClickException("Pin store was not initialized.")
        public_key = store.resign() if resign else store.rotate_key(grace_days)
    except (OSError, ValueError, PinSigningError) as exc:
        raise _error(exc) from exc
    click.echo(
        "Re-signed pins with the current key." if resign else f"Rotated signing key ({grace_days}-day grace)."
    )
    click.echo(f"Public key: {public_key}")


@pin_command.command("trust-key")
@click.option("--add", "public_key", required=True, metavar="PUBLICHEX", help="Trust this raw public key.")
def pin_trust_key(public_key: str) -> None:
    """Add an externally supplied public key to the local trust store."""
    from mcp_audit.pin_signing import PinSigningError, trust_key

    try:
        kid = trust_key(public_key)
    except (OSError, ValueError, PinSigningError) as exc:
        raise _error(exc) from exc
    click.echo(f"Trusted signing key {kid}.")


async def _run_pin(
    server_name: str | None,
    store: object,
    verify_artifacts: bool = False,
    download_artifacts: bool = False,
    redact_args: bool = True,
    extra_config: str | None = None,
    config_only: bool = False,
) -> None:
    from mcp_audit.overrides import DEFAULT_OVERRIDE_PATH, OverrideApplier, load_override_config
    from mcp_audit.pinning import PinStore as PS

    assert isinstance(store, PS)
    override_applier = OverrideApplier(load_override_config(DEFAULT_OVERRIDE_PATH))
    report = await _scan_for_pins(extra_config, config_only, override_applier)
    duplicate_names = _duplicate_server_names(report.audits) | _rejected_server_names(report)
    verifier, artifact_verifier = _make_registry_verifiers(verify_artifacts, download_artifacts)

    matched = False
    skipped_ambiguous: set[str] = set()
    for audit in report.audits:
        if server_name is not None and audit.server.name != server_name:
            continue
        matched = True
        if audit.server.name in duplicate_names:
            if audit.server.name not in skipped_ambiguous:
                console.print(terminal_safe(_ambiguous_pin_message(audit.server.name)), style="yellow")
                skipped_ambiguous.add(audit.server.name)
            continue
        if refused := _refused_name(audit.server.name):
            console.print(terminal_safe(refused), style="yellow")
            continue
        if config_only and _pinned_with_another_launch(store, audit.server):
            message = (
                f"Kept the pin of '{audit.server.name}': it was made for another launch command "
                "or address, or does not say which. If this is the same server, review it with "
                f"`mcp-audit pin --refresh {audit.server.name}`. If not, give this config a pin file of its "
                "own with --pin-file."
            )
            console.print(terminal_safe(one_line(message)), style="yellow")
            continue
        if audit.connection_status != "connected":
            console.print(
                terminal_safe(
                    f"Skipped '{audit.server.name}': connection {audit.connection_status}."
                    " Use scan --skip-connect for config-only review; pins require live tool schemas."
                ),
                style="yellow",
            )
            continue
        pkg_hashes = await anyio.to_thread.run_sync(verifier.capture, audit.server) if verifier else None
        art_capture = await _capture_artifacts(artifact_verifier, audit.server)
        for warning in art_capture.warnings:
            console.print(terminal_safe(warning), style="yellow")
        art_hashes = art_capture.hashes
        pin_options: _PinServerOptions = {"redact_args": redact_args}
        if audit.protocol is not None:
            pin_options["protocol"] = audit.protocol
        store.pin_server(
            audit.server.name,
            audit.tools,
            audit.server,
            pkg_hashes or None,
            art_hashes or None,
            **pin_options,
        )
        suffix = ""
        if pkg_hashes:
            suffix += f" (+{len(pkg_hashes)} registry hash(es))"
        if art_hashes:
            suffix += f" (+{len(art_hashes)} artifact byte-hash(es))"
        console.print(
            terminal_safe(f"Pinned {len(audit.tools)} tool(s) for '{audit.server.name}'{suffix}."),
            style="green",
        )

    if server_name is not None and not matched:
        error_console.print(
            terminal_safe(f"Server '{server_name}' not found — nothing was pinned."), style="red"
        )
        raise SystemExit(1)


def _make_registry_verifiers(
    verify_artifacts: bool, download_artifacts: bool
) -> tuple[PackageVerifier | None, ArtifactVerifier | None]:
    """Build the MCP025/MCP026 verifiers sharing one RegistryClient (per-scan cache).

    Sharing the client means a package's registry JSON — which carries both the
    published hash and the artifact download URL — is fetched once when both checks run.
    """
    if not (verify_artifacts or download_artifacts):
        return None, None
    from mcp_audit.pkgverify import ArtifactVerifier, PackageVerifier, RegistryClient

    client = RegistryClient()
    package_verifier = PackageVerifier(fetch=client.fetch_hash) if verify_artifacts else None
    artifact_verifier = ArtifactVerifier(fetch=client.fetch_artifact) if download_artifacts else None
    return package_verifier, artifact_verifier


async def _capture_artifacts(
    verifier: ArtifactVerifier | None, server_config: ServerConfig
) -> ArtifactCapture:
    """Download + hash a server's pinned artifacts off the event loop.

    Returns the full capture (storable ``{ref_key: sha256}`` hashes plus any
    warnings for refused tamper-suspected / unverifiable artifacts). The caller
    decides how to surface warnings — console for humans, the JSON payload for
    ``--json`` — so the structured-output path never loses the signal or corrupts
    its stream with console writes. Empty capture when no verifier.
    """
    from mcp_audit.pkgverify import ArtifactCapture

    if verifier is None:
        return ArtifactCapture()
    return await anyio.to_thread.run_sync(verifier.capture, server_config)


async def _run_pin_refresh(
    server_name: str,
    store: object,
    apply_refresh: bool,
    json_status: bool = False,
    verify_artifacts: bool = False,
    download_artifacts: bool = False,
    redact_args: bool = True,
    extra_config: str | None = None,
    config_only: bool = False,
) -> None:
    """Review drift for one server and optionally refresh its pin baseline."""
    from mcp_audit.overrides import DEFAULT_OVERRIDE_PATH, OverrideApplier, load_override_config
    from mcp_audit.pinning import PinStore as PS
    from mcp_audit.pkgverify import ArtifactCapture

    assert isinstance(store, PS)
    verifier, artifact_verifier = _make_registry_verifiers(verify_artifacts, download_artifacts)
    override_applier = OverrideApplier(load_override_config(DEFAULT_OVERRIDE_PATH))
    report = await _scan_for_pins(extra_config, config_only, override_applier)

    matching_audits = [audit for audit in report.audits if audit.server.name == server_name]
    if not matching_audits:
        if json_status:
            click.echo(_pin_refresh_json(server_name, 0, [], applied=False, error="server not found"))
            return
        console.print(terminal_safe(f"Server '{server_name}' not found."), style="yellow")
        return
    refused = _refused_name(server_name)
    if refused or len(matching_audits) > 1 or server_name in _rejected_server_names(report):
        error = refused or _ambiguous_pin_message(server_name)
        if json_status:
            click.echo(_pin_refresh_json(server_name, 0, [], applied=False, error=error))
            return
        console.print(terminal_safe(error), style="yellow")
        return

    audit = matching_audits[0]
    if audit.connection_status != "connected":
        if json_status:
            click.echo(
                _pin_refresh_json(
                    audit.server.name,
                    len(audit.tools),
                    [],
                    applied=False,
                    error=f"connection {audit.connection_status}",
                )
            )
            return
        console.print(
            terminal_safe(
                f"Skipped '{audit.server.name}': connection {audit.connection_status}."
                " Pin refresh requires live tool schemas."
            ),
            style="yellow",
        )
        return

    migrate_unsigned_v2 = store.unsigned_v2_migration_allowed(audit.server.name)
    if not migrate_unsigned_v2 and not store.baseline_trusted(audit.server.name):
        verification_error = store.verification_message(audit.server.name)
        if not verification_error:
            verification_error = f"Pin for {audit.server.name} failed signature verification."
        if json_status:
            click.echo(
                _pin_refresh_json(
                    audit.server.name,
                    len(audit.tools),
                    [],
                    applied=False,
                    error=verification_error,
                )
            )
        else:
            error_console.print(terminal_safe(verification_error), style="red")
        return

    # A v1 baseline is never compared (3.0 does not hash v1), so the review
    # shows the full current surface, as for a first pin. In a mixed entry the
    # v2 rows compare and every tool with a retained v1 row is reviewed as new.
    v1_baseline = store.v1_baseline(audit.server.name)
    legacy = store.legacy_tool_names(audit.server.name)
    baseline_note = (
        _UNSIGNED_V2_MIGRATION_NOTE
        if migrate_unsigned_v2
        else _LEGACY_V1_NOTE
        if v1_baseline
        else _MIXED_V1_NOTE
        if legacy
        else None
    )
    if v1_baseline:
        findings = store.new_pin_review(audit.server.name, audit.tools)
    else:
        findings = store.check_drift(audit.server.name, audit.tools, review_unsigned_v2=migrate_unsigned_v2)
        findings += store.new_pin_review(audit.server.name, [t for t in audit.tools if t.name in legacy])
    uncovered_fields = store.uncovered_field_rows(audit.server.name, audit.tools)
    # Every tool reviewed as new shows the redacted surface --apply would store,
    # so an injected description or a new input property is visible before apply.
    new_names = {finding.tool_name for finding in findings if finding.status == DriftStatus.NEW}
    new_surfaces = {
        tool.name: store.tool_review_surface(tool) for tool in audit.tools if tool.name in new_names
    }
    # The pin hash covers the raw served text; name the fields where credential
    # redaction withheld part of it so it is inspected before --apply.
    new_withheld = {
        tool.name: store.withheld_surface_fields(tool) for tool in audit.tools if tool.name in new_names
    }
    escalation_findings, provenance_findings = _refresh_security_deltas(
        store, audit, review_unsigned_v2=migrate_unsigned_v2
    )
    # Capture registry hashes only when we will actually re-pin (network call,
    # offloaded to a thread so it doesn't block the event loop).
    refresh_pkgs = (
        await anyio.to_thread.run_sync(verifier.capture, audit.server)
        if (verifier and apply_refresh)
        else None
    )
    art_capture = (
        await _capture_artifacts(artifact_verifier, audit.server) if apply_refresh else ArtifactCapture()
    )
    refresh_artifacts = art_capture.hashes
    if json_status:
        if apply_refresh:
            pin_options: _PinServerOptions = {"redact_args": redact_args}
            if migrate_unsigned_v2:
                pin_options["migrate_unsigned_v2"] = True
            if audit.protocol is not None:
                pin_options["protocol"] = audit.protocol
            store.pin_server(
                audit.server.name,
                audit.tools,
                audit.server,
                refresh_pkgs or None,
                refresh_artifacts or None,
                **pin_options,
            )
        click.echo(
            _pin_refresh_json(
                audit.server.name,
                len(audit.tools),
                findings,
                escalation_findings,
                provenance_findings,
                applied=apply_refresh,
                artifact_warnings=art_capture.warnings,
                uncovered_fields=uncovered_fields,
                baseline_note=baseline_note,
                new_surfaces=new_surfaces,
                new_withheld=new_withheld,
            )
        )
        return

    for warning in art_capture.warnings:
        console.print(terminal_safe(warning), style="yellow")

    _render_pin_refresh_review(
        audit.server.name,
        len(audit.tools),
        findings,
        escalation_findings,
        provenance_findings,
        baseline_note=baseline_note,
        new_surfaces=new_surfaces,
        new_withheld=new_withheld,
    )
    if uncovered_fields:
        from rich.table import Table

        table = Table("Tool", "Field", "Review note")
        for row in uncovered_fields:
            table.add_row(terminal_safe(row["tool_name"]), row["field"], row["summary"])
        console.print(table)

    if not apply_refresh:
        console.print(
            "[yellow]Review complete; no pins were changed. Rerun with --apply to refresh.[/yellow]"
        )
        return

    final_pin_options: _PinServerOptions = {"redact_args": redact_args}
    if migrate_unsigned_v2:
        final_pin_options["migrate_unsigned_v2"] = True
    if audit.protocol is not None:
        final_pin_options["protocol"] = audit.protocol
    store.pin_server(
        audit.server.name,
        audit.tools,
        audit.server,
        refresh_pkgs or None,
        refresh_artifacts or None,
        **final_pin_options,
    )
    console.print(
        terminal_safe(f"Refreshed {len(audit.tools)} pin(s) for '{audit.server.name}'."), style="green"
    )


def _refresh_security_deltas(
    store: object,
    audit: ServerAudit,
    *,
    review_unsigned_v2: bool = False,
) -> tuple[list[EscalationFinding], list[ProvenanceFinding]]:
    """Compute capability-escalation and provenance deltas vs the pin baseline.

    Surfaced unconditionally in the refresh preview so security-significant
    changes (a tool that gained a dangerous capability, a swapped launch
    command, a new credential key) are reviewed before --apply blesses the new
    baseline. Returns empty lists when no baseline exists yet.
    """
    from mcp_audit.escalation import EscalationAnalyzer
    from mcp_audit.pinning import PinStore as PS
    from mcp_audit.provenance import ProvenanceAnalyzer

    assert isinstance(store, PS)
    escalation_findings: list[EscalationFinding] = []
    provenance_findings: list[ProvenanceFinding] = []

    baseline_tools = store.baseline_tools(audit.server.name, review_unsigned_v2=review_unsigned_v2)
    if baseline_tools:
        escalation_findings = EscalationAnalyzer().analyze_server(
            audit.server.name,
            baseline_tools,
            audit.tools,
            uncovered_annotations=store.legacy_tool_names(audit.server.name),
        )

    baseline_config = store.baseline_config(audit.server.name, review_unsigned_v2=review_unsigned_v2)
    if baseline_config:
        provenance_findings = ProvenanceAnalyzer().analyze_server(audit.server, baseline_config)

    return escalation_findings, provenance_findings


def _duplicate_server_names(audits: list[ServerAudit]) -> set[str]:
    return set(duplicate_server_config_counts([audit.server for audit in audits]))


def _refuse_unread(problems: list[str]) -> None:
    """Stop if a config was not read in full: another server of the same name may be missing here."""
    if problems:
        raise click.ClickException(
            "Not every config was read in full, so it is not known which servers there are. "
            "No pins were changed.\n  "
            + "\n  ".join(one_line(problem) for problem in problems)
            + "\nRepair this first (an empty config file can hold {} or be deleted), or use one config "
            "only, with a pin file of its own: --config FILE --config-only --pin-file PINS. "
            "To remove one pin: mcp-audit pin --clear NAME"
        )


def _config_error(extra_config: str, exc: ValueError) -> click.ClickException:
    """Say what is wrong with --config. The text of the exception can repeat a password from the argument."""
    cause = exc.__cause__
    if "Config file not found" in str(cause):
        reason = "file not found"
    elif isinstance(cause, (OSError, UnicodeError)):
        reason = f"it cannot be read ({type(cause).__name__})"
    else:
        reason = "it is not a JSON file with an MCP server map"
    return click.ClickException(f"--config {one_line(extra_config)}: {reason}")


async def _scan_for_pins(
    extra_config: str | None, config_only: bool, override_applier: OverrideApplier
) -> AuditReport:
    """Scan for pinning. Refuses if the same scan did not read every config in full."""
    try:
        report = await run_scan(
            ScanOptions(extra_config=extra_config, config_only=config_only),
            override_applier=override_applier,
            console=console,
            _allow_sharding=False,
        )
    except ValueError as exc:
        if extra_config is None:
            raise
        raise _config_error(extra_config, exc) from exc
    health = report.config_health_findings
    unread = ("config_parse_failure", "duplicate_config_key")  # a rejected entry always has its name
    _refuse_unread([finding.summary for finding in health if finding.finding_type in unread])
    return report


def _rejected_server_names(report: AuditReport) -> set[str]:
    """Names of rejected entries. One can share its name, and so its pin, with a valid entry."""
    return {
        finding.server_name
        for finding in report.config_health_findings
        if finding.finding_type == "malformed_server_entry" and finding.server_name is not None
    }


def _ambiguous_pin_message(server_name: str) -> str:
    return (
        f"Skipped '{server_name}': server name appears in multiple discovered MCP configs. "
        "Pins are keyed by server name, so rename duplicate MCP server entries before pinning."
    )


def _pin_refresh_json(
    server_name: str,
    tool_count: int,
    drift_findings: list[DriftFinding],
    escalation_findings: list[EscalationFinding] | None = None,
    provenance_findings: list[ProvenanceFinding] | None = None,
    *,
    applied: bool,
    error: str | None = None,
    artifact_warnings: list[str] | None = None,
    uncovered_fields: list[dict[str, str]] | None = None,
    baseline_note: str | None = None,
    new_surfaces: dict[str, dict[str, object]] | None = None,
    new_withheld: dict[str, dict[str, int]] | None = None,
) -> str:
    import json

    new_surfaces = new_surfaces or {}
    new_withheld = new_withheld or {}
    escalation_findings = escalation_findings or []
    provenance_findings = provenance_findings or []
    artifact_warnings = artifact_warnings or []
    counts = {status.value: 0 for status in DriftStatus}
    for finding in drift_findings:
        counts[finding.status.value] += 1
    payload = {
        "server": server_name,
        "current_tool_count": tool_count,
        "applied": applied,
        "error": error,
        "drift_counts": counts,
        "drift": [
            {
                "tool_name": finding.tool_name,
                "status": finding.status.value,
                "summary": finding.summary,
                "details": finding.details,
                "remediation": finding.remediation,
                # Additive: the redacted surface --apply would store for a new tool,
                # and the fields where redaction withheld served text the hash covers.
                "current_surface": new_surfaces.get(finding.tool_name),
                "current_surface_redacted": (
                    sorted(new_withheld.get(finding.tool_name, {}))
                    if finding.tool_name in new_surfaces
                    else None
                ),
            }
            for finding in drift_findings
        ],
        "escalation": [
            {
                "rule_id": finding.rule_id,
                "kind": finding.kind.value,
                "severity": finding.severity.value,
                "tool_name": finding.tool_name,
                "title": finding.title,
                "description": finding.description,
            }
            for finding in escalation_findings
        ],
        "provenance": [
            {
                "rule_id": finding.rule_id,
                "kind": finding.kind.value,
                "severity": finding.severity.value,
                "title": finding.title,
                "summary": finding.summary,
            }
            for finding in provenance_findings
        ],
        "artifact_warnings": artifact_warnings,
        "uncovered_fields": uncovered_fields or [],
        # Additive: false when the compared baseline could not be verified.
        "baseline_verified": baseline_note is None,
        "baseline_note": baseline_note,
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def _render_pin_refresh_review(
    server_name: str,
    tool_count: int,
    drift_findings: list[DriftFinding],
    escalation_findings: list[EscalationFinding] | None = None,
    provenance_findings: list[ProvenanceFinding] | None = None,
    *,
    baseline_note: str | None = None,
    new_surfaces: dict[str, dict[str, object]] | None = None,
    new_withheld: dict[str, dict[str, int]] | None = None,
) -> None:
    from rich.table import Table

    new_surfaces = new_surfaces or {}
    new_withheld = new_withheld or {}
    escalation_findings = escalation_findings or []
    provenance_findings = provenance_findings or []
    counts = {status: 0 for status in DriftStatus}
    for finding in drift_findings:
        counts[finding.status] += 1

    console.print(
        Text.assemble(
            ("Pin refresh review:", "bold"), terminal_safe(f" {server_name} ({tool_count} current tool(s))")
        )
    )
    if baseline_note is not None:
        console.print(terminal_safe(baseline_note), style="bold yellow")
    if not (drift_findings or escalation_findings or provenance_findings):
        if baseline_note == _LEGACY_V1_NOTE:
            console.print(
                "[yellow]The legacy v1 baseline is not compared and the server exposes no tools; "
                "--apply writes an empty v2 baseline.[/yellow]"
            )
            return
        if baseline_note == _MIXED_V1_NOTE:
            console.print(
                "[yellow]No drift in the compared v2 rows. The retained v1 rows are not compared "
                "and no served tool matches them; --apply drops them.[/yellow]"
            )
            return
        if baseline_note is not None:
            console.print(
                "[yellow]The pin baseline could not be verified; no differences from the unverified "
                "baseline were found. Review the current tools before signing.[/yellow]"
            )
            return
        console.print("[green]No drift found. Current tools already match the pin baseline.[/green]")
        return

    if drift_findings:
        console.print(
            terminal_safe(
                f"{counts[DriftStatus.NEW]} new, {counts[DriftStatus.CHANGED]} changed, "
                f"{counts[DriftStatus.REMOVED]} removed"
            ),
            style="yellow",
        )

        table = Table(show_header=True)
        table.add_column("Status", style="yellow")
        table.add_column("Tool", style="cyan")
        table.add_column("Review note")

        for finding in drift_findings:
            table.add_row(
                terminal_safe(finding.status.value),
                terminal_safe(finding.tool_name),
                terminal_safe(finding.summary or ", ".join(finding.details) or "Review before refreshing."),
            )

        console.print(table)
        _render_new_tool_surfaces(drift_findings, new_surfaces, new_withheld)

    _render_refresh_security_section(
        "Capability escalation",
        [(f.rule_id, f.severity.value, f.tool_name, f.title) for f in escalation_findings],
    )
    _render_refresh_security_section(
        "Launch-config / provenance drift",
        [(f.rule_id, f.severity.value, f.server_name, f.summary) for f in provenance_findings],
    )


def _render_new_tool_surfaces(
    drift_findings: list[DriftFinding],
    new_surfaces: dict[str, dict[str, object]],
    new_withheld: dict[str, dict[str, int]],
) -> None:
    """Print the redacted snapshot of each tool reviewed as new, one bounded line per field.

    A field whose served text was partly withheld by credential redaction is
    flagged, never shown: the pin hash still covers that text.
    """
    for finding in drift_findings:
        surface = new_surfaces.get(finding.tool_name)
        if finding.status != DriftStatus.NEW or surface is None:
            continue
        withheld = new_withheld.get(finding.tool_name, {})
        console.print(
            Text.assemble(
                ("New tool surface", "bold"),
                terminal_safe(f" ({finding.tool_name}), the redacted snapshot --apply would store:"),
            )
        )
        for field, value in surface.items():
            console.print(
                Text.assemble(("  ", ""), (field, "cyan"), ": ", terminal_safe(_bounded_json(value))),
                soft_wrap=True,
            )
            if field in withheld:
                console.print(
                    f"    {withheld[field]} value(s) withheld by credential redaction; the pin hash "
                    "covers the served text; inspect the server before --apply.",
                    style="bold yellow",
                    soft_wrap=True,
                )


def _bounded_json(value: object) -> str:
    rendered = compact_json_bytes(value, allow_nan=True).decode("utf-8")
    if len(rendered) <= _SURFACE_FIELD_LIMIT:
        return rendered
    return (
        f"{rendered[:_SURFACE_FIELD_LIMIT]}… ({len(rendered) - _SURFACE_FIELD_LIMIT} more chars; "
        "see `pin --refresh SERVER --json` for the full value)"
    )


def _render_refresh_security_section(
    heading: str,
    rows: list[tuple[str, str, str, str]],
) -> None:
    """Render an escalation/provenance delta table in the refresh preview.

    These are shown unconditionally (no --escalation-check / --provenance-check
    needed) so a rug-pull or launch swap can't slip through a baseline refresh.
    """
    if not rows:
        return
    from rich.table import Table

    console.print(
        Text.assemble((strip_controls(heading), "bold red"), " — review before refreshing the baseline:")
    )
    table = Table(show_header=True)
    table.add_column("Rule", style="magenta")
    table.add_column("Severity", style="red")
    table.add_column("Target", style="cyan")
    table.add_column("What changed")
    for rule_id, severity, target, detail in rows:
        table.add_row(
            terminal_safe(rule_id), terminal_safe(severity), terminal_safe(target), terminal_safe(detail)
        )
    console.print(table)


def _render_pin_status(store: object, json_status: bool) -> None:
    from mcp_audit.pinning import PinStore as PS

    assert isinstance(store, PS)
    statuses = store.status()
    total_tools = sum(status.tool_count for status in statuses)

    if json_status:
        import json

        warnings = [
            {
                "code": warning.code,
                "message": warning.message,
                "check": warning.check,
                "servers": warning.servers,
            }
            for status in statuses
            for warning in store.schema_warnings(status.server_name)
        ]
        payload = {
            "pin_file": str(store.path),
            "server_count": len(statuses),
            "total_tools": total_tools,
            "warnings": warnings,
            "servers": [
                {
                    "name": status.server_name,
                    "tool_count": status.tool_count,
                    "oldest_pinned_at": _datetime_or_none(status.oldest_pinned_at),
                    "newest_pinned_at": _datetime_or_none(status.newest_pinned_at),
                    "age": _pin_age(status.newest_pinned_at),
                    **store.signing_status(status.server_name),
                }
                for status in statuses
            ],
        }
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return

    console.print(
        Text.assemble(("Pin baseline:", "bold"), f" {len(statuses)} server(s), {total_tools} tool(s)")
    )
    console.print(terminal_safe(f"Pin file: {store.path}"), style="dim")

    if not statuses:
        console.print("[dim]No servers pinned.[/dim]")
        return

    from rich.table import Table

    table = Table(show_header=True)
    table.add_column("Server", style="cyan")
    table.add_column("Tools", justify="right")
    table.add_column("Oldest pin")
    table.add_column("Last pin")
    table.add_column("Age")
    table.add_column("Schema")
    table.add_column("Signed")
    table.add_column("Key ID")
    table.add_column("Verification")

    for status in statuses:
        signing = store.signing_status(status.server_name)
        table.add_row(
            terminal_safe(status.server_name),
            terminal_safe(str(status.tool_count)),
            terminal_safe(_datetime_or_unknown(status.oldest_pinned_at)),
            terminal_safe(_datetime_or_unknown(status.newest_pinned_at)),
            terminal_safe(_pin_age(status.newest_pinned_at)),
            terminal_safe(str(signing.get("schema", "unknown"))),
            terminal_safe(str(signing.get("signed", False))),
            terminal_safe(str(signing.get("kid") or "—")),
            terminal_safe(_status_verification(signing)),
        )

    console.print(table)
    for status in statuses:
        for warning in store.schema_warnings(status.server_name):
            console.print(terminal_safe(warning.message), style="yellow")
    for status in statuses:
        public_key = store.signing_status(status.server_name).get("trusted_public_key")
        if (
            isinstance(public_key, str)
            and len(public_key) == 64
            and all(c in "0123456789abcdef" for c in public_key)
        ):
            # Plain output keeps a copyable CI key intact on narrow terminals.
            click.echo(f"Trusted public key for {strip_controls(status.server_name)} (CI): {public_key}")


def _status_verification(signing: dict[str, object]) -> str:
    state = signing.get("verification")
    label = str(state) if state else "none"
    if signing.get("baseline_usable") is False:
        label += " (withheld)"
    return label


def _configured_pin_server_names(extra_config: str | None, config_only: bool) -> set[str]:
    """Every server name the configs mention, rejected entries included.

    Refuses when a config or a part of one was not read: a pin whose server is only
    there would look stale, and cleaning would delete its baseline for good.
    """
    from mcp_audit.engine import _parse_extra_config

    errors: list[ConfigParseError] = []
    configs = [] if config_only else discover_all_configs(None, errors)
    if extra_config:
        try:
            configs.extend(_parse_extra_config(Path(extra_config), errors))
        except ValueError as exc:
            raise _config_error(extra_config, exc) from exc
    names = {server.name for server in configs}
    problems: list[str] = []
    for error in errors:
        if error.finding_type == "malformed_server_entry" and error.server_name is not None:
            names.add(error.server_name)
            note = f"'{error.server_name}' in {error.path} is rejected ({error.reason}); its pin is kept."
            click.echo(one_line(note), err=True)
        else:
            problems.append(f"{error.path}: {error.reason}")
    _refuse_unread(problems)
    return names


def _typed_length(name: str) -> int | None:
    """How many bytes the name has as an argument, or None if a program would get another name.

    A name from a JSON file can hold a NUL, or halves of characters that arrive joined.
    """
    try:
        encoded = os.fsencode(name)
    except UnicodeEncodeError:
        return None
    return len(encoded) if b"\0" not in encoded and os.fsdecode(encoded) == name else None


def _refused_name(name: str) -> str | None:
    length = _typed_length(name)
    if length is not None and length <= _MAX_NAME_BYTES:
        return None
    return f"Skipped '{one_line(name)[:80]}': no command could safely name it to remove its pin."


def _pinned_with_another_launch(store: PinStore, server: ServerConfig) -> bool:
    """Whether the pin of this name may belong to another server. A tampered pin is refused elsewhere."""
    if server.name not in store.pinned_servers() or not store.baseline_trusted(server.name):
        return False
    saved = store.baseline_config(server.name) or {}
    url = redact_url(server.url) if server.url is not None else None
    return (
        saved.get("command") != server.command
        or saved.get("url") != url
        or saved.get("transport") != server.transport.value
        or redact_data(saved.get("args")) != redact_data(server.args)
    )


def _render_pin_stale(
    store: object,
    json_status: bool,
    extra_config: str | None = None,
    config_only: bool = False,
    clear_stale: bool = False,
) -> None:
    """List pins whose server no config mentions, and how to remove one. Changes nothing."""
    from mcp_audit.pinning import PinStore as PS

    assert isinstance(store, PS)
    discovered_names = _configured_pin_server_names(extra_config, config_only)
    stale = store.stale_baselines(discovered_names)
    if stale:
        click.echo(_UNSEEN_CONFIGS_NOTE, err=True)
    lengths = [_typed_length(status.server_name) for status in stale]
    if any(length is None or length > _MAX_ARGUMENT_BYTES for length in lengths):
        click.echo(
            "The pin of a name that can't be typed stays. It does nothing, because no config can be "
            "pinned under it any more.",
            err=True,
        )

    if json_status:
        import json

        payload: dict[str, object] = {
            "pin_file": str(store.path),
            "discovered_server_count": len(discovered_names),
            "pinned_server_count": len(store.status()),
            "stale_server_count": len(stale),
            "stale_servers": [
                {
                    "name": status.server_name,
                    "tool_count": status.tool_count,
                    "oldest_pinned_at": _datetime_or_none(status.oldest_pinned_at),
                    "newest_pinned_at": _datetime_or_none(status.newest_pinned_at),
                    "age": _pin_age(status.newest_pinned_at),
                    "reason": status.reason,
                    "remediation": status.remediation,
                }
                for status in stale
            ],
        }
        if clear_stale:
            # 3.x consumers read these. This command never removes anything.
            payload |= {"applied": False, "removed_server_count": 0, "removed_servers": []}
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return

    console.print(
        Text.assemble(
            ("Stale pin baselines:", "bold"), f" {len(stale)} server(s) not found in current configs"
        )
    )
    console.print(terminal_safe(f"Pin file: {store.path}"), style="dim")

    if not stale:
        console.print("[green]No stale server baselines found.[/green]")
        return

    from rich.table import Table

    table = Table(show_header=True)
    table.add_column("Server", style="cyan")
    table.add_column("Tools", justify="right")
    table.add_column("Last pin")
    table.add_column("Age")

    for status in stale:
        table.add_row(
            terminal_safe(status.server_name),
            terminal_safe(str(status.tool_count)),
            terminal_safe(_datetime_or_unknown(status.newest_pinned_at)),
            terminal_safe(_pin_age(status.newest_pinned_at)),
        )

    console.print(table)
    console.print("[yellow]Review only; no pins were changed.[/yellow]")
    click.echo("Remove one with `mcp-audit pin --clear NAME`, with the same --pin-file and --signing-key.")


def _datetime_or_none(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _datetime_or_unknown(value: datetime | None) -> str:
    return value.isoformat(timespec="seconds") if value else "unknown"


def _pin_age(value: datetime | None) -> str:
    if value is None:
        return "unknown"
    now = datetime.now(UTC)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    seconds = max(0, int((now - value).total_seconds()))
    if seconds < 60:
        return "less than 1m"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes}m"
    hours = minutes // 60
    if hours < 48:
        return f"{hours}h"
    days = hours // 24
    return f"{days}d"
