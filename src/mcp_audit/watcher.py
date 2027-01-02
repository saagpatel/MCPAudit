"""Watch subcommand — re-run scan on MCP config file changes."""

from __future__ import annotations

import json
import logging
import os
import stat
import tempfile
from collections import Counter
from collections.abc import AsyncIterator, Callable
from contextlib import aclosing
from pathlib import Path
from typing import Any

import anyio
import click
import yaml
from rich.console import Console
from rich.text import Text

from mcp_audit.artifact_paths import refuse_client_configs, refuse_hard_links, validate_artifact_paths
from mcp_audit.discovery import _DISCOVERERS
from mcp_audit.models import AuditReport, ClientType, ServerAudit
from mcp_audit.redaction import one_line, one_line_error, one_line_path
from mcp_audit.report import ReportGenerator
from mcp_audit.report import error_console as _error_console
from mcp_audit.terminal_text import TerminalSafeLogFilter, terminal_safe

logger = logging.getLogger(__name__)
logger.addFilter(TerminalSafeLogFilter())

_console = Console()

_Seen = dict[Path, tuple[int, ...]]


@click.command("watch")
@click.option("--json", "json_output", default=None, metavar="PATH", help="Write JSON on each re-scan.")
@click.option("--sarif", "sarif_output", default=None, metavar="PATH", help="Write SARIF on each re-scan.")
@click.option("--skip-connect", is_flag=True, default=False, help="Skip server connections.")
@click.option(
    "--connect-project-configs",
    is_flag=True,
    default=False,
    help="Connect to project-scope configs too; may execute code from the current checkout.",
)
@click.option("--clients", default=None, help="Comma-separated client filter.")
@click.option("--timeout", default=10, show_default=True, help="Connection timeout in seconds.")
@click.option("--verbose", is_flag=True, default=False, help="Show per-tool permission details.")
@click.option("--config", "extra_config", default=None, metavar="PATH", help="Extra config file.")
@click.option(
    "--override-config",
    "override_config_path",
    default=None,
    metavar="PATH",
    help="Override config YAML (default: ~/.mcp-audit.yaml).",
)
def watch_command(
    json_output: str | None,
    sarif_output: str | None,
    skip_connect: bool,
    clients: str | None,
    timeout: int,
    verbose: bool,
    extra_config: str | None,
    override_config_path: str | None,
    connect_project_configs: bool = False,
) -> None:
    """Watch MCP config files and re-scan on changes. Requires mcp-audits[watch]."""
    anyio.run(
        _watch_loop,
        json_output,
        sarif_output,
        skip_connect,
        clients,
        timeout,
        verbose,
        extra_config,
        override_config_path,
        connect_project_configs,
    )


async def _watch_loop(
    json_output: str | None,
    sarif_output: str | None,
    skip_connect: bool,
    clients_str: str | None,
    timeout: int,
    verbose: bool,
    extra_config: str | None,
    override_config_path: str | None,
    connect_project_configs: bool = False,
) -> None:
    try:
        from watchfiles import awatch  # type: ignore[import-not-found, unused-ignore]
    except ImportError:
        _error_console.print("[red]watchfiles not installed. Run: pip install 'mcp-audits[watch]'[/red]")
        raise SystemExit(1) from None

    from mcp_audit.client_filter import _parse_clients
    from mcp_audit.engine import ScanOptions, run_scan
    from mcp_audit.overrides import DEFAULT_OVERRIDE_PATH, OverrideApplier, load_override_config

    client_list = _parse_clients(clients_str)
    cfg_path = Path(override_config_path) if override_config_path else DEFAULT_OVERRIDE_PATH
    try:
        override_applier = OverrideApplier(load_override_config(cfg_path))
    except (OSError, ValueError, RecursionError, yaml.YAMLError) as exc:
        _error_console.print(
            terminal_safe(f"Cannot use override config {one_line_path(cfg_path)}: {type(exc).__name__}"),
            style="red",
        )
        raise SystemExit(1) from None
    scan_options = ScanOptions(
        pin_check=True,
        skip_connect=skip_connect,
        connect_project_configs=connect_project_configs,
        clients=client_list,
        timeout=timeout,
        extra_config=extra_config,
    )
    gen = ReportGenerator(console=_console)

    extra_path = Path(extra_config) if extra_config else None
    from mcp_audit.pinning import DEFAULT_PIN_PATH

    read: list[Path] = []  # every config a scan of this run came across
    previous: AuditReport | None = None

    def look() -> _Seen:
        return _readable(_get_watch_paths(client_list, extra_path))

    def check_outputs() -> None:
        inputs = [*_get_watch_paths(client_list, extra_path), *read, cfg_path, DEFAULT_PIN_PATH]
        _validate_watch_outputs(json_output, sarif_output, list(dict.fromkeys(inputs)))

    async def scan_and_write() -> None:
        nonlocal previous
        try:
            report = await run_scan(
                scan_options, config_paths=read, override_applier=override_applier, console=_console
            )
        except (OSError, ValueError) as exc:
            raise click.ClickException(one_line_error(exc, extra_path)) from exc
        if previous is not None:
            _render_diff(previous, report)
        previous = report
        gen.render_terminal(report, verbose=verbose)
        _render_pin_warnings(report)
        check_outputs()
        _write_outputs(report, json_output, sarif_output)

    try:
        check_outputs()
        if extra_path is None and not any(map(os.path.lexists, _get_watch_paths(client_list))):
            _console.print("[yellow]No config files found to watch.[/yellow]")
            return
        seen = look()
        _console.print(
            terminal_safe(f"Watching {len(seen)} config file(s) for changes. Ctrl+C to stop."), style="dim"
        )
        await scan_and_write()
    except click.ClickException as exc:
        _error_console.print(terminal_safe(exc.format_message()), style="red")
        raise SystemExit(exc.exit_code) from None

    async for _change in _changes(awatch, look, seen):
        _console.rule("[dim]Config changed — re-scanning[/dim]")
        try:
            await scan_and_write()
        except click.ClickException as exc:
            _error_console.print(terminal_safe(f"{exc.format_message()} - still watching"), style="red")


async def _changes(awatch: Any, look: Callable[[], _Seen], seen: _Seen) -> AsyncIterator[None]:
    """Yield each time a config was changed, replaced, removed or added since the last look.

    watchfiles only says when to look, at the latest after its timeout of some seconds:
    it can lose a file that is replaced or removed, so each change starts it anew.
    """
    while True:
        try:
            async with aclosing(awatch(*map(str, seen), yield_on_timeout=True)) as wakeups:
                async for _wakeup in wakeups:
                    if (now := look()) != seen:
                        break
                else:
                    return
        except (OSError, RuntimeError) as exc:  # watchfiles raises both
            if (now := look()) == seen:
                _error_console.print(
                    terminal_safe(f"Cannot watch: {one_line_error(exc, *seen)}"), style="red"
                )
                raise SystemExit(1) from None
        seen = now
        yield


def _render_pin_warnings(report: AuditReport) -> None:
    for warning in report.redacted().warnings:
        if warning.code == "pin_baseline_withheld":
            _console.print(terminal_safe(warning.message))


def _get_watch_paths(clients: list[ClientType] | None = None, extra_config: Path | None = None) -> list[Path]:
    """Every place where a scan looks for a config, whether or not a file is there now."""
    paths: list[Path] = []
    for client in clients if clients is not None else _DISCOVERERS:
        discoverer = _DISCOVERERS.get(client)
        if discoverer is None:
            continue
        try:
            paths.extend(discoverer().config_paths())
        except (OSError, RuntimeError):
            continue  # the scan passes over this client too
    if extra_config is not None:
        paths.append(extra_config)
    return list(dict.fromkeys(paths))


def _readable(paths: list[Path]) -> _Seen:
    """The configs that can be read now, with what changes when one is edited or replaced."""
    seen: _Seen = {}
    for path in paths:
        try:
            info = path.stat()
        except (OSError, ValueError):
            continue
        if os.access(path, os.R_OK):  # watchfiles stops on a file it may not read
            seen[path] = (info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns)
    return seen


def _render_diff(prev: AuditReport, curr: AuditReport) -> None:
    """Show added/removed servers and significant risk score changes."""

    def identity(audit: ServerAudit) -> tuple[str, ...]:
        server = audit.server
        place = (server.config_path, server.project_path or "", server.config_pointer or "")
        return (server.client.value, server.scope, server.name, *place)

    prev_names = {identity(a): a for a in prev.audits}
    curr_names = {identity(a): a for a in curr.audits}
    labels = Counter(key[:3] for key in prev_names.keys() | curr_names.keys())

    def label(key: tuple[str, ...]) -> str:
        """Client, scope and name, with the place in the config where these are not enough."""
        text = ":".join((*key[:2], one_line(key[2])))
        if labels[key[:3]] > 1:
            config_path, project_path, pointer = key[3:]
            # A pointer into a project holds the project's address: keep only the map name.
            parts = pointer.split("/")[1:-1]
            map_name = "/".join(parts[2:] if parts[:1] == ["projects"] else parts)
            place = (one_line_path(config_path), one_line_path(project_path), one_line(map_name))
            text += " in " + " ".join(filter(None, place))
        return terminal_safe(text).plain

    added = set(curr_names) - set(prev_names)
    removed = set(prev_names) - set(curr_names)

    for key in sorted(added):
        _console.print(Text.assemble("  ", (f"+ {label(key)}", "green"), " (new server)"))
    for key in sorted(removed):
        _console.print(Text.assemble("  ", (f"- {label(key)}", "red"), " (removed)"))

    for identity_key in sorted(set(prev_names) & set(curr_names)):
        prev_score = prev_names[identity_key].risk_score
        curr_score = curr_names[identity_key].risk_score
        if prev_score and curr_score:
            delta = curr_score.composite - prev_score.composite
            if abs(delta) >= 0.5:
                sign = "+" if delta > 0 else ""
                color = "red" if delta > 0 else "green"
                _console.print(
                    Text.assemble(
                        "  ",
                        (
                            f"{label(identity_key)}: {prev_score.composite:.1f} → "
                            f"{curr_score.composite:.1f} ({sign}{delta:.1f})",
                            color,
                        ),
                    )
                )


def _write_outputs(report: AuditReport, json_output: str | None, sarif_output: str | None) -> None:
    """Write each configured report on its own, then name all that failed."""

    def write_json(path: Path) -> None:
        ReportGenerator(console=_console).render_json(report, path)

    def write_sarif(path: Path) -> None:
        from mcp_audit.sarif import SarifGenerator

        _atomic_write_text(path, json.dumps(SarifGenerator().generate(report), indent=2))

    failed: list[str] = []
    for flag, output, write in (("--json", json_output, write_json), ("--sarif", sarif_output, write_sarif)):
        if not output:
            continue
        try:
            write(Path(output))
        except OSError as exc:
            failed.append(
                f"Cannot write {flag} {one_line_path(output)}: {exc.strerror or type(exc).__name__}"
            )
    if failed:
        raise click.ClickException("; ".join(failed))


def _validate_watch_outputs(json_output: str | None, sarif_output: str | None, inputs: list[Path]) -> None:
    outputs = [
        ("--json", Path(json_output) if json_output else None),
        ("--sarif", Path(sarif_output) if sarif_output else None),
    ]
    validate_artifact_paths(outputs, inputs)
    # Last, so that an output which is an input file is still named as that.
    refuse_client_configs([(flag, path) for flag, path in outputs if path], rewritten=True)
    refuse_hard_links(outputs, behind_links_only=True)


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or (path.exists() and not stat.S_ISREG(path.stat().st_mode)):
        path.write_text(text, encoding="utf-8")
        return
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else None
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(text)
        if mode is not None:
            os.chmod(temp_name, mode)
        os.replace(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
