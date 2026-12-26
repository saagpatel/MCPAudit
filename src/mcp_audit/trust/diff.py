"""Compare what two versions of one MCP server did, from saved trust cards.

A pure function over cards: no containers, no network. Each side is one or more
cards from repeat runs of the same version. A line is reported as a change only
when it appeared in every new run and in no old run. Effects that differ between
repeat runs of one version are listed apart as "needs review", never as a change.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from mcp_audit.trust.models import Phase, VerdictCard
from mcp_audit.trust.verdict import hosts

DIFF_SCHEMA = "mcp-audit.trust-diff/1"
NOT_PROOF = (
    "A clean result is not proof of safety. It means these runs, with made-up inputs and only "
    "the tools declared read-only (plus any --safe-tool), showed no new effect."
)

Kind = Literal[
    "host",
    "file",
    "call_failed",
    "install_script",
    "tool_added",
    "tool_removed",
    "tool_altered",
    "tool_varies",
]

_HOME = re.compile(r"^(?:/home/[^/]+|/Users/[^/]+|/root)(?=/|$)")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_ISO = re.compile(
    r"\d{8}T\d{6}Z?"
    r"|\d{4}-\d{2}-\d{2}(?:[T_ -]\d{2}[:._-]?\d{2}(?:[:._-]?\d{2}(?:[._-]\d{3,9})?)?)?Z?"
)
_HEX = re.compile(r"(?<![0-9A-Za-z])(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]{8,}(?![0-9A-Za-z])")
_LONGNUM = re.compile(r"(?<!\d)\d{9,}(?!\d)")
# Python's tempfile adds exactly eight characters; a longer name is a chosen one and stays visible.
_TMPNAME = re.compile(r"(?<![A-Za-z0-9])tmp[a-z0-9_]{8}(?![A-Za-z0-9_])")


def normalize_path(path: str) -> str:
    """Make random names comparable: home prefix, temp folders, ids, timestamps."""
    path = _HOME.sub("~", path.strip())
    path = _UUID.sub("<id>", path)
    path = _ISO.sub("<ts>", path)
    path = _HEX.sub("<hex>", path)
    path = _LONGNUM.sub("<ts>", path)
    return _TMPNAME.sub("<tmp>", path)


def normalize_host(host: str) -> str:
    """Lower case, no trailing dot, and random ids in host labels made comparable."""
    host = re.sub(r"\.(?=(?::\d+|\s|$))", "", host.strip().lower())
    host = _UUID.sub("<id>", host)
    return _HEX.sub("<hex>", host)


class DiffLine(BaseModel):
    kind: Kind
    where: str
    text: str

    def key(self) -> tuple[str, str, str]:
        return (self.kind, self.where, self.text)


class SideCounts(BaseModel):
    runs: int
    tools_listed: int
    tools_run_min: int
    tools_run_max: int
    tools_failed: int = 0

    def label(self) -> str:
        ran = (
            str(self.tools_run_min)
            if self.tools_run_min == self.tools_run_max
            else f"{self.tools_run_min} to {self.tools_run_max}"
        )
        failed = f", {self.tools_failed} call(s) failed" if self.tools_failed else ""
        return (
            f"{ran} of {self.tools_listed} tools ran{failed} ({self.runs} run{'s' if self.runs != 1 else ''})"
        )


class TrustDiff(BaseModel):
    schema_: str = Field(default=DIFF_SCHEMA, alias="schema")
    target: str
    old_version: str | None = None
    new_version: str | None = None
    old: SideCounts
    new: SideCounts
    changes: list[DiffLine] = Field(default_factory=list)
    needs_review: list[DiffLine] = Field(default_factory=list)
    # What these runs could not compare. With a gap, "no changes" is not a full answer.
    gaps: list[str] = Field(default_factory=list)
    not_compared: str | None = None
    note: str = NOT_PROOF

    model_config = {"populate_by_name": True}


@dataclass
class _Run:
    effects: set[tuple[str, str, str]] = field(default_factory=set)
    tools: dict[str, tuple[object, ...]] = field(default_factory=dict)
    called: set[str] = field(default_factory=set)
    ran: int = 0
    failed: int = 0


def _phase_group(phase: Phase) -> str:
    return f"tool:{phase.tool}" if phase.tool else phase.name


def _effects(card: VerdictCard) -> _Run:
    run = _Run()
    failed_tools: set[str] = set()
    for phase in card.observation.phases:
        group = _phase_group(phase)
        for host in hosts(phase.network):
            run.effects.add(("host", group, normalize_host(host)))
        for change in phase.file_changes:
            path = normalize_path(change.path)
            what = (
                f"files created and removed again in {path}"
                if change.entries_only
                else f"{change.change} {path}"
            )
            run.effects.add(("file", group, what))
        if phase.tool and (phase.error or phase.is_error):
            run.effects.add(("call_failed", group, "the call returned an error"))
            failed_tools.add(phase.tool)
    for script in card.target.package.install_scripts if card.target.package else []:
        run.effects.add(("install_script", "install", f"{script}; what it does is not recorded"))
    for tool in card.observation.tools:
        run.tools[tool.name] = (
            tool.definition_sha256,
            tool.description,
            tool.read_only_hint,
            tool.destructive_hint,
            tool.open_world_hint,
            tuple(tool.inferred),
            tuple(tool.injection),
        )
    # Not from `exercised`, which a card sets only for calls that worked.
    run.called = {phase.tool for phase in card.observation.phases if phase.tool}
    run.failed, run.ran = len(failed_tools), len(run.called - failed_tools)
    return run


def _usable(card: VerdictCard) -> str | None:
    obs, name = card.observation, card.target.input
    if obs.mode != "container":
        return f"{name}: not run in a container ({obs.mode}); effects cannot be compared"
    # What was not recorded could be the very thing that is new, so only a whole observation counts.
    if obs.missing or obs.status != "complete" or not obs.phases:
        return f"{name}: the run was not whole. " + " ".join(filter(None, [obs.error, *obs.missing]))
    # A finished card can leave out changes that were judged; then they are not here to compare.
    if any(phase.file_changes_truncated for phase in obs.phases):
        return f"{name}: the card leaves out some of its file changes"
    return None


def _counts(runs: list[_Run]) -> SideCounts:
    return SideCounts(
        runs=len(runs),
        tools_listed=min(len(r.tools) for r in runs),
        tools_run_min=min(r.ran for r in runs),
        tools_run_max=max(r.ran for r in runs),
        tools_failed=max(r.failed for r in runs),
    )


def _version(cards: Sequence[VerdictCard]) -> str | None:
    pkg = cards[0].target.package
    return (pkg.version if pkg else None) or cards[0].target.server_version


def _line(key: tuple[str, str, str]) -> DiffLine:
    kind, where, text = key
    label = {
        "host": "host tried",
        "file": "file write",
        "call_failed": "call failed",
        "install_script": "declares an npm install script",
    }[kind]
    return DiffLine(kind=kind, where=where, text=f"{label}: {text}")  # type: ignore[arg-type]


def _gaps(old: list[_Run], new: list[_Run]) -> list[str]:
    """What was not looked at, in words. A tool that is new or gone is a change, not a gap."""
    found = [
        f"No tool call worked in at least one {side} run, so only startup, shutdown and the tool list "
        "could be compared."
        for side, runs in (("old", old), ("new", new))
        if min(r.ran for r in runs) == 0
    ]
    listed = set.intersection(*(set(r.tools) for r in new))
    before = set().union(*(r.called for r in old))
    now = set.intersection(*(r.called for r in new))
    return found + [
        f"{name} was called in the old version but not in every new run; what it does now is unseen."
        for name in sorted((before - now) & listed)
    ]


def _tool_change(name: str, old: list[_Run], new: list[_Run]) -> tuple[str, str] | None:
    """One tool across both sides: added, removed or changed only when every run agrees."""
    old_seen = [r.tools.get(name) for r in old]
    new_seen = [r.tools.get(name) for r in new]
    old_sigs = {x for x in old_seen if x is not None}
    new_sigs = {x for x in new_seen if x is not None}
    if None not in new_seen and not old_sigs:
        return ("tool_added", f"tool added: {name}")
    if None not in old_seen and not new_sigs:
        return ("tool_removed", f"tool removed: {name}")
    if None not in old_seen and None not in new_seen and len(new_sigs) == 1 and not new_sigs & old_sigs:
        return ("tool_altered", f"tool changed: {name}")
    if old_sigs != new_sigs or (old_sigs and (None in old_seen) != (None in new_seen)):
        return ("tool_varies", f"tool differs between repeat runs: {name}")
    return None


def diff_cards(old: Sequence[VerdictCard], new: Sequence[VerdictCard]) -> TrustDiff:
    """Changes between two versions. Each side holds one or more repeat-run cards."""
    if not old or not new:
        raise ValueError("Each side needs at least one card.")
    problems = [p for p in (_usable(c) for c in (*old, *new)) if p]
    old_runs = [_effects(c) for c in old]
    new_runs = [_effects(c) for c in new]
    result = TrustDiff(
        target=new[0].target.server_name or new[0].target.input,
        old_version=_version(old),
        new_version=_version(new),
        old=_counts(old_runs),
        new=_counts(new_runs),
    )
    if problems:
        result.not_compared = "Not compared. " + "; ".join(problems)
        return result
    old_any = set().union(*(r.effects for r in old_runs))
    new_all = set.intersection(*(r.effects for r in new_runs))
    stable = new_all - old_any
    unstable: set[tuple[str, str, str]] = set()
    for side in (old_runs, new_runs):
        every = set.intersection(*(r.effects for r in side))
        some = set().union(*(r.effects for r in side))
        unstable |= some - every
    unstable -= stable
    changes = [_line(k) for k in sorted(stable)]
    known = {f"tool:{name}" for r in old_runs for name in r.tools}
    watched = {f"tool:{name}" for name in set.intersection(*(r.called for r in old_runs))}
    for line in changes:
        if line.kind in {"host", "file"} and line.where in known - watched:
            line.text += " (this tool was not called in every old run)"
    review = [_line(k) for k in sorted(unstable)]
    for name in sorted({n for r in (*old_runs, *new_runs) for n in r.tools}):
        verdict = _tool_change(name, old_runs, new_runs)
        if verdict is None:
            continue
        kind, text = verdict
        line = DiffLine(kind=kind, where=f"tool:{name}", text=text)  # type: ignore[arg-type]
        (review if kind == "tool_varies" else changes).append(line)
    result.changes = changes
    result.needs_review = review
    result.gaps = _gaps(old_runs, new_runs)
    return result


def load_cards(paths: Sequence[str | Path]) -> list[VerdictCard]:
    return [VerdictCard.model_validate_json(Path(p).read_text(encoding="utf-8")) for p in paths]
