"""`mcp-audit trust-diff TARGET OLD NEW`: what did the update change?"""

from __future__ import annotations

import json
from pathlib import Path

import anyio
import click

from mcp_audit.trust import diff_render
from mcp_audit.trust.diff import TrustDiff
from mcp_audit.trust.diff_run import PairOutcome, compare_pair, parse_list
from mcp_audit.trust.models import VerdictCard
from mcp_audit.trust.resolve import DEFAULT_REGISTRY_URL, Resolver, TargetError, default_fetcher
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
from mcp_audit.trust.verdict import server_key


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
@click.option("--safe-tool", "safe_tools", multiple=True, help="Also exercise this tool. Repeatable.")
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
    and in no OLD run: new hosts tried, new file writes, and tools added, removed or
    changed. Effects that differ between runs of one version are listed as "needs
    review", never as changes. A server that needs an account or real keys is not run
    and gets a grey row. A clean result is not proof of safety.

    TARGET is npm:PACKAGE, pypi:PACKAGE or a registry name, without a version.
    Exit codes: 0 nothing new and everything compared, 1 changes or needs-review lines,
    3 something was not compared (a failed or partial run, a server that was not run,
    or no container app).
    """
    try:
        if list_file is not None:
            if target or old or new:
                raise click.UsageError("Use either --list or TARGET OLD NEW, not both.")
            rows = parse_list(list_file.read_text(encoding="utf-8"))
        elif target and old and new:
            rows = parse_list(f"{target} {old} {new}")
        else:
            raise click.UsageError("Give TARGET OLD NEW, or --list FILE.")
    except TargetError as exc:
        raise click.UsageError(str(exc)) from None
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
    directory.mkdir(parents=True, exist_ok=True)
    outcomes: list[PairOutcome] = []
    current = [0]

    def keep(label: str, index: int, card: VerdictCard) -> None:
        runs = directory / "runs"
        runs.mkdir(exist_ok=True)
        path = runs / f"{current[0] + 1:02d}-{server_key(card.target)}-{label}-{index}.json"
        path.write_text(card.model_dump_json(by_alias=True, indent=2) + "\n", encoding="utf-8")

    stopped: list[str] = []

    async def go() -> None:
        for number, row in enumerate(rows):
            current[0] = number
            try:
                outcomes.append(await compare_pair(*row, resolver, options, repeats, on_card=keep))
            except (RuntimeUnavailable, SandboxError) as exc:
                if not outcomes:
                    raise
                stopped.append(str(exc))
                outcomes.extend(
                    PairOutcome(r[0], skipped_reason="the container runtime stopped before this row ran.")
                    for r in rows[number:]
                )
                return

    try:
        anyio.run(go)
    except TargetError as exc:
        raise click.UsageError(str(exc)) from None
    except (RuntimeUnavailable, SandboxError) as exc:
        click.echo(f"Error: {exc}", err=True)
        click.echo("Nothing was compared. Start a container runtime and rerun.", err=True)
        raise SystemExit(3) from None
    diffs: list[TrustDiff] = [o.diff for o in outcomes if o.diff is not None]
    skipped = [(o.target, o.skipped_reason or "") for o in outcomes if o.skipped_reason]
    if stopped:
        click.echo(f"Error: {stopped[0]}", err=True)
    payload = {
        "schema": "mcp-audit.trust-diff-set/1",
        "diffs": [d.model_dump(by_alias=True) for d in diffs],
        "not_run": [{"target": t, "reason": r} for t, r in skipped],
    }
    (directory / "diff.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (directory / "diff.html").write_text(diff_render.html(diffs, skipped), encoding="utf-8")
    if as_json:
        click.echo(json.dumps(payload, indent=2))
    else:
        for diff in diffs:
            click.echo(diff_render.terminal(diff))
            click.echo("")
        for name, reason in skipped:
            click.echo(f"Not run: {diff_render._t(name)}: {diff_render._t(reason)}")
        click.echo(f"Written: {directory / 'diff.json'}, {directory / 'diff.html'}")
    if any(d.changes or d.needs_review for d in diffs):
        raise SystemExit(1)
    if not diffs or skipped or any(d.not_compared for d in diffs):
        # Exit 3 whenever something was not compared, so a clean exit never hides a gap.
        raise SystemExit(3)
    raise SystemExit(0)
