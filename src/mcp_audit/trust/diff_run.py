"""Run two versions of a server the same way, several times each, and compare the cards."""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import anyio

from mcp_audit.trust.diff import TrustDiff, diff_cards
from mcp_audit.trust.models import PackageRef, Resolution, VerdictCard
from mcp_audit.trust.resolve import Resolver, TargetError, is_exact_version, parse_target
from mcp_audit.trust.run import TrustOptions, TrustResult, run_trust
from mcp_audit.trust.shown import shown

_KEYISH = re.compile(
    r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|COOKIE|AUTH|WEBHOOK|DSN|DATABASE_URL|CONN(ECTION)?_?(STRING|URL))"
    r"|(^|_)(PAT|BEARER|PASS|PASSPHRASE)(_|$)|(POSTGRES|POSTGRESQL|MYSQL|MONGO|MONGODB|REDIS)_(URL|URI)",
    re.IGNORECASE,
)
MAX_LIST = 20

Runner = Callable[[str], Awaitable[TrustResult]]


def with_version(target: str, version: str) -> str:
    """TARGET without a version plus one version, in that target kind's own syntax."""
    parsed = parse_target(target)
    if parsed.version:
        raise TargetError("Give the target without a version; the old and new versions come after it.")
    if parsed.kind in {"url", "local"}:
        raise TargetError("trust-diff compares published versions: registry, npm or PyPI targets only.")
    version = version.strip()
    if version == "latest" or (parsed.kind != "registry" and not is_exact_version(parsed.kind, version)):
        raise TargetError("Both versions must be exact, such as 1.2.3.")
    versioned = f"{target.strip()}{'==' if parsed.kind == 'pypi' else '@'}{version}"
    parse_target(versioned)
    return versioned


def needs_account(package: PackageRef | None) -> list[str]:
    """Required settings that look like real keys. Such a server gets no run."""
    if package is None:
        return []
    return sorted(v.name for v in package.env if v.required and (v.secret or _KEYISH.search(v.name)))


def cannot_run(resolution: Resolution) -> str | None:
    """Why this server gets no container run. Remote servers are never contacted."""
    package = resolution.package
    if package is None:
        if resolution.remote is not None:
            return "it is a remote server, which has no versions to run here; it was not contacted."
        reasons = [c.summary for c in resolution.checks if c.status in {"fail", "unknown"}]
        return "no package was found for this version. " + " ".join(reasons)
    if package.registry_type not in {"npm", "pypi"} or package.transport not in {None, "stdio"}:
        return (
            f"{package.registry_type} package with {package.transport or 'unknown'} transport; only npm and "
            "PyPI programs started locally can be run."
        )
    if any(check.id == "package.version" and check.status == "warn" for check in resolution.checks):
        # Both runs would get today's newest release, whatever versions were asked for.
        return "its registry entry names no exact package version, so there is nothing fixed to compare."
    return None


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
        reason = cannot_run(resolution)
        if reason is not None:
            return PairOutcome(target, skipped_reason=shown(reason))
        keys = needs_account(resolution.package)
        if keys:
            return PairOutcome(
                target,
                skipped_reason=f"needs an account or real keys ({shown(', '.join(keys))}); it was not run.",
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
