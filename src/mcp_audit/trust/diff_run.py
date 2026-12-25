"""Run two versions of a server the same way, several times each, and compare the cards."""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import anyio

from mcp_audit.trust.diff import TrustDiff, diff_cards
from mcp_audit.trust.models import PackageRef, VerdictCard
from mcp_audit.trust.resolve import Resolver, TargetError, parse_target
from mcp_audit.trust.run import TrustOptions, TrustResult, run_trust

_KEYISH = re.compile(
    r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|COOKIE|AUTH|WEBHOOK|DSN|DATABASE_URL|CONN(ECTION)?_?(STRING|URL))"
    r"|(^|_)(PAT|BEARER)(_|$)",
    re.IGNORECASE,
)
MAX_LIST = 20

Runner = Callable[[str], Awaitable[TrustResult]]


def with_version(target: str, version: str) -> str:
    """TARGET without a version plus one version, in that target kind's own syntax."""
    parsed = parse_target(target)
    if parsed.version:
        raise TargetError(f"Give {target!r} without a version; the old and new versions come after it.")
    if parsed.kind in {"url", "local"}:
        raise TargetError("trust-diff compares published versions: registry, npm or PyPI targets only.")
    glue = "==" if parsed.kind == "pypi" else "@"
    versioned = f"{target.strip()}{glue}{version.strip()}"
    parse_target(versioned)
    return versioned


def needs_account(package: PackageRef | None) -> list[str]:
    """Required settings that look like real keys. Such a server gets no run."""
    if package is None:
        return []
    return sorted(v.name for v in package.env if v.required and (v.secret or _KEYISH.search(v.name)))


@dataclass
class PairOutcome:
    target: str
    diff: TrustDiff | None = None
    skipped_reason: str | None = None


async def compare_pair(
    target: str,
    old: str,
    new: str,
    resolver: Resolver,
    options: TrustOptions,
    repeats: int,
    runner: Runner | None = None,
    on_card: Callable[[str, int, VerdictCard], None] | None = None,
) -> PairOutcome:
    old_target, new_target = with_version(target, old), with_version(target, new)
    run = runner or (lambda raw: run_trust(raw, resolver, options))
    for versioned in (new_target, old_target):
        resolution = await anyio.to_thread.run_sync(resolver.resolve, versioned)
        keys = needs_account(resolution.package)
        if keys:
            return PairOutcome(
                target,
                skipped_reason=f"needs an account or real keys ({', '.join(keys)}); it was not run.",
            )
    old_cards: list[VerdictCard] = []
    new_cards: list[VerdictCard] = []
    # Alternate old and new so slow drift on the machine lands on both sides.
    for index in range(repeats):
        for label, raw, cards in (("old", old_target, old_cards), ("new", new_target, new_cards)):
            card = (await run(raw)).card
            cards.append(card)
            if on_card is not None:
                on_card(label, index + 1, card)
    return PairOutcome(target, diff=diff_cards(old_cards, new_cards))


def parse_list(text: str) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 3:
            raise TargetError(f"List line {number}: expected TARGET OLD NEW.")
        with_version(parts[0], parts[1])
        with_version(parts[0], parts[2])
        rows.append((parts[0], parts[1], parts[2]))
    if not rows:
        raise TargetError("The list has no servers.")
    if len(rows) > MAX_LIST:
        raise TargetError(f"The list has more than {MAX_LIST} servers.")
    return rows
