"""`mcp-audit trust-diff TARGET OLD NEW`: what did the update change?"""

from __future__ import annotations

import json
import os
import warnings
from contextlib import suppress
from pathlib import Path

import anyio
import click

from mcp_audit.artifact_paths import refuse_client_configs
from mcp_audit.redaction import one_line_path
from mcp_audit.trust import diff_render
from mcp_audit.trust.cli import _open, _outputs, _place, _put
from mcp_audit.trust.diff import TrustDiff
from mcp_audit.trust.diff_run import PairOutcome, compare_pair, parse_list
from mcp_audit.trust.models import VerdictCard
from mcp_audit.trust.resolve import (
    DEFAULT_REGISTRY_URL,
    Resolver,
    TargetError,
    checked_url,
    default_fetcher,
)
from mcp_audit.trust.run import TrustOptions
from mcp_audit.trust.sandbox import (
    DEFAULT_NODE_IMAGE,
    DEFAULT_PYTHON_IMAGE,
    DEFAULT_SINK_BASE_IMAGE,
    RuntimeUnavailable,
    SandboxConfig,
    SandboxError,
)
from mcp_audit.trust.session import ExercisePlan
from mcp_audit.trust.shown import without_logs


@click.command("trust-diff")
@click.argument("target", required=False)
@click.argument("old", required=False)
@click.argument("new", required=False)
@click.option(
    "--list",
    "list_file",
    type=click.Path(dir_okay=False, exists=True, path_type=Path),
    help="Text file with one 'TARGET OLD NEW' per line; writes one page for all of them.",
)
@click.option("--repeats", default=2, show_default=True, type=click.IntRange(2, 5), help="Runs per version.")
@click.option(
    "--out",
    "out_dir",
    type=click.Path(file_okay=False, path_type=Path),
    help="Directory for diff.json, diff.html and the run cards [default: ./mcp-audit-trust-diff].",
)
@click.option("--json", "as_json", is_flag=True, help="Print the diff as JSON instead of text.")
@click.option(
    "--safe-tool",
    "safe_tools",
    multiple=True,
    help="Allow calls to this tool without a read-only hint; safety checks and the call budget "
    "still apply. Repeatable.",
)
@click.option("--max-calls", default=10, show_default=True, type=click.IntRange(0, 50))
@click.option("--call-timeout", default=20.0, show_default=True, type=click.FloatRange(1, 300))
@click.option("--allow-install-scripts", is_flag=True, help="Run npm install scripts and PyPI source builds.")
@click.option("--runtime", default="docker", show_default=True, help="Docker-compatible container CLI.")
@click.option("--registry-url", default=DEFAULT_REGISTRY_URL, show_default=True)
@click.option("--node-image", default=DEFAULT_NODE_IMAGE, show_default=True)
@click.option("--python-image", default=DEFAULT_PYTHON_IMAGE, show_default=True)
@click.option("--sink-image", default=DEFAULT_SINK_BASE_IMAGE, show_default=True)
def trust_diff(
    target: str | None,
    old: str | None,
    new: str | None,
    list_file: Path | None,
    repeats: int,
    out_dir: Path | None,
    as_json: bool,
    safe_tools: tuple[str, ...],
    max_calls: int,
    call_timeout: float,
    allow_install_scripts: bool,
    runtime: str,
    registry_url: str,
    node_image: str,
    python_image: str,
    sink_image: str,
) -> None:
    """Compare two versions of an MCP server before you update (experimental).

    Runs OLD and NEW the same way in the sealed container of `trust`, with the same
    made-up inputs, REPEATS times each, and reports only effects seen in every NEW run
    and in no OLD run: new hosts tried, new file writes, new npm install scripts, and
    tools added, removed or changed. Effects that differ between runs of one version are
    listed as "needs review", never as changes. A server that needs an account or real
    keys, or that cannot run in a container, is not run and gets a grey row. Proxy
    settings are not passed on, so an install behind a proxy can fail. A clean result is
    not proof of safety.

    TARGET is npm:PACKAGE, pypi:PACKAGE or a registry name, without a version.
    Exit codes: 0 nothing new and everything compared, 1 changes or needs-review lines,
    3 no change was seen but something was not compared (a failed or partial run, no
    working tool call, a server that was not run, or no container app), 130 stopped with Ctrl-C.
    """
    try:
        if list_file is not None:
            if target or old or new:
                raise click.UsageError("Use either --list or TARGET OLD NEW, not both.")
            try:
                listed = list_file.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                raise click.UsageError("The --list file could not be read as text.") from None
            rows = parse_list(listed)
        elif target and old and new:
            rows = parse_list(f"{target} {old} {new}")
        else:
            raise click.UsageError("Give TARGET OLD NEW, or --list FILE.")
    except TargetError as exc:
        raise click.UsageError(str(exc)) from None
    try:
        if not checked_url(registry_url).startswith("https://"):
            raise TargetError("The registry address must use https://.")
    except TargetError as exc:
        raise click.BadParameter(str(exc), param_hint="--registry-url") from None
    options = TrustOptions(
        sandbox=SandboxConfig(
            binary=runtime,
            node_image=node_image,
            python_image=python_image,
            sink_base_image=sink_image,
            allow_install_scripts=allow_install_scripts,
        ),
        plan=ExercisePlan(max_calls=max_calls, call_timeout=call_timeout, safe_tools=frozenset(safe_tools)),
    )
    resolver = Resolver(default_fetcher(registry_url), registry_url)
    directory = out_dir or Path("mcp-audit-trust-diff")
    _outputs([directory], None)  # Refuses a link.
    # Every run deletes and writes these, and the run cards beside them, so a folder of settings is refused.
    pages = [("--out", directory / name) for name in ("diff.json", "diff.html")]
    refuse_client_configs(pages, rewritten=True)
    try:
        with _Folder(directory) as folder:
            code = _compare(rows, resolver, options, repeats, folder, as_json)
    except _NotWritten as exc:
        click.echo(f"Error: Not every file could be written ({exc}). Choose a folder with --out.", err=True)
        code = 3
    raise SystemExit(code)


class _NotWritten(Exception):
    """Apart from other system errors, such as those of the network."""


class _Folder:
    """The output folder, open during the whole run: every file goes there, whatever its name leads to."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def __enter__(self) -> _Folder:
        try:
            self._opened = _open([self.path])
            self._place = _place(self.path)
            for name in ("diff.json", "diff.html"):
                # A page from an earlier comparison must not be read as the answer to this one.
                with suppress(FileNotFoundError):
                    os.unlink(self.path / name if self._opened is None else name, dir_fd=self._opened)
        except OSError as exc:
            raise _NotWritten(type(exc).__name__) from None
        return self

    def __exit__(self, *_: object) -> None:
        if self._opened is not None:
            os.close(self._opened)

    def put(self, name: str, text: str) -> None:
        if self._opened is None and _place(self.path) != self._place:
            raise _NotWritten("the output folder was replaced")
        try:
            _put(self._opened, self.path / name, text)
        except OSError as exc:
            raise _NotWritten(type(exc).__name__) from None


def _echo(text: str) -> None:
    """An output that is not UTF-8 gets "?" for what it cannot print, never an error."""
    encoding = click.get_text_stream("stdout").encoding or "utf-8"
    click.echo(text.encode(encoding, "replace").decode(encoding))


def _compare(
    rows: list[tuple[str, str, str]],
    resolver: Resolver,
    options: TrustOptions,
    repeats: int,
    folder: _Folder,
    as_json: bool,
) -> int:
    """Compare every row, write and print the result, and return the exit code."""
    outcomes: list[PairOutcome] = []

    def keep(label: str, index: int, card: VerdictCard) -> None:
        name = f"{len(outcomes) + 1:02d}-{card.target.client_key}-{label}-{index}.json"
        folder.put(name, card.model_dump_json(by_alias=True, indent=2) + "\n")

    async def go() -> None:
        for row in rows:
            outcomes.append(await compare_pair(*row, resolver, options, repeats, on_card=keep))

    stopped = ""
    try:
        # Also while the event loop closes; warnings of libraries can hold what a server sent.
        with without_logs(), warnings.catch_warnings(action="ignore"):
            anyio.run(go)
    except KeyboardInterrupt:
        click.echo("Stopped; no comparison was written.", err=True)
        return 130
    except _NotWritten:
        raise
    except (RuntimeUnavailable, SandboxError) as exc:
        stopped = str(exc)
    except Exception as exc:  # noqa: BLE001 - a traceback would repeat text from outside
        stopped = f"The check stopped unexpectedly ({type(exc).__name__})."
    if stopped:
        click.echo(f"Error: {stopped}", err=True)
        if not outcomes:
            click.echo("Nothing was compared.", err=True)
            return 3
        # What was finished before stays.
        outcomes += [PairOutcome(row[0], skipped_reason=stopped) for row in rows[len(outcomes) :]]
    diffs: list[TrustDiff] = [o.diff for o in outcomes if o.diff is not None]
    skipped = [(o.target, o.skipped_reason or "") for o in outcomes if o.skipped_reason]
    payload = {
        "schema": "mcp-audit.trust-diff-set/1",
        "diffs": [d.model_dump(by_alias=True) for d in diffs],
        "not_run": [{"target": t, "reason": r} for t, r in skipped],
    }
    folder.put("diff.json", json.dumps(payload, indent=2) + "\n")
    folder.put("diff.html", diff_render.html(diffs, skipped))
    if as_json:
        click.echo(json.dumps(payload, indent=2))
    else:
        for diff in diffs:
            _echo(diff_render.terminal(diff) + "\n")
        for name, reason in skipped:
            _echo(f"Not run: {diff_render._t(name)}: {diff_render._t(reason)}")
        _echo(
            f"Written: {one_line_path(folder.path / 'diff.json')}, {one_line_path(folder.path / 'diff.html')}"
        )
    if any(d.changes or d.needs_review for d in diffs):
        return 1
    if not diffs or skipped or any(d.not_compared or d.gaps for d in diffs):
        # Exit 3 whenever something was not compared, so a clean exit never hides a gap.
        return 3
    return 0
