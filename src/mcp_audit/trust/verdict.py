"""Turn a resolution and an observation into mismatches, a verdict, suggested lines, and a pin."""

from __future__ import annotations

import json
import re
from collections.abc import Set
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import PurePosixPath
from typing import Literal
from urllib.parse import urlsplit

from mcp_audit import __version__
from mcp_audit.models import ToolAnnotations, ToolInfo
from mcp_audit.trust.models import (
    FileChange,
    Mismatch,
    NetworkEvent,
    Observation,
    Phase,
    PinnedHints,
    PinnedTool,
    Proof,
    Resolution,
    Severity,
    Suggestion,
    ToolSummary,
    TrustPin,
    Verdict,
    VerdictCard,
    surface_digest,
)
from mcp_audit.trust.resolve import LAUNCH_PLACEHOLDER, SYNTHETIC_VALUE
from mcp_audit.trust.sandbox import HARMLESS, HOME
from mcp_audit.trust.shown import cleaned, shown, shown_arguments, shown_name

_LOCAL_CLAIM = re.compile(
    r"\b(local(?:ly)?|offline|no network|on-device|never (?:sends|leaves)|private)\b", re.I
)
_NAMESPACE_CHECKS = {"namespace.repository", "namespace.remote_host", "namespace.package_ownership"}


def utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def hosts(events: list[NetworkEvent]) -> list[str]:
    """Distinct destinations; a lookup is folded into a later connect to the same host."""
    seen: dict[str, None] = {}
    connected = {e.host for e in events if e.kind == "tcp" and e.host} | {
        e.sni or e.http_host for e in events if e.kind == "tcp" and (e.sni or e.http_host)
    }
    for event in events:
        if event.kind == "udp":
            seen["udp (destination not recorded)"] = None
            continue
        if event.kind == "dns" and event.host in connected:
            continue
        # An attempt without a usable name is still an attempt.
        host = event.sni or event.http_host or event.host or event.ip or "unknown"
        seen[f"{host}:{event.port or 0}" if event.kind == "tcp" else f"{host} (lookup)"] = None
    return list(seen)


def some(items: list[str], limit: int) -> str:
    """The first items. A text that leaves some out says how many and where they are."""
    more = len(items) - limit
    return ", ".join(items[:limit]) + (f" and {more} more (see card.json)" if more > 0 else "")


def _home(path: str) -> str:
    return "$HOME" + path.removeprefix(HOME) if path == HOME or path.startswith(HOME + "/") else path


def mismatches(resolution: Resolution, observation: Observation, drift: list[Mismatch]) -> list[Mismatch]:
    found: list[Mismatch] = []
    for check in resolution.checks:
        if check.status == "fail":
            found.append(Mismatch(severity="high", rule="TBC-RESOLVE", summary=check.summary))
        elif check.status == "warn":
            severity: Severity = (
                "medium" if check.id in _NAMESPACE_CHECKS or check.id == "registry.listed" else "low"
            )
            found.append(Mismatch(severity=severity, rule="TBC-RESOLVE", summary=check.summary))
    if resolution.package and resolution.package.install_scripts:
        found.append(
            Mismatch(
                severity="low",
                rule="TBC-INSTALL-SCRIPTS",
                summary="Declares npm install scripts ("
                + ", ".join(resolution.package.install_scripts)
                + "). They run only with --allow-install-scripts, and their effects are not recorded.",
            )
        )
    tools = {t.name: t for t in observation.tools}
    for tool in observation.tools:
        if tool.injection:
            found.append(
                Mismatch(
                    severity="high",
                    rule="TBC-INJECTION",
                    tool=tool.name,
                    summary=f"Tool text matches prompt-injection patterns: {', '.join(tool.injection)}.",
                )
            )
    all_events: list[NetworkEvent] = []
    for phase in observation.phases:
        all_events.extend(phase.network)
        found.extend(_phase_mismatches(phase, tools.get(phase.tool or "")))
    if all_events and resolution.description and _LOCAL_CLAIM.search(resolution.description):
        found.append(
            Mismatch(
                severity="medium",
                rule="TBC-LOCAL-CLAIM-NET",
                summary="Its description reads as local or offline, yet it tried to reach "
                + some(hosts(all_events), 5)
                + ".",
            )
        )
    found.extend(drift)
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return sorted(found, key=lambda m: (order[m.severity], m.rule, m.tool or ""))


MAX_SHOWN_CHANGES = 200
_HARMLESS = {tuple(place.split("/")) for place in HARMLESS}
# What other programs read or run later. It only decides between low and medium, so it can have gaps.
_LASTING = {
    tuple(path.split("/"))
    for path in (
        ".bashrc .bash_profile .bash_login .bash_logout .bash_aliases .profile .zshrc .zshenv .zprofile "
        ".zlogin .zlogout .kshrc .cshrc .tcshrc .login .inputrc .envrc .ssh .gnupg .gitconfig .netrc .npmrc "
        ".yarnrc .yarnrc.yml .pypirc .curlrc .wgetrc .vim .vimrc .emacs .emacs.d .tmux.conf .xinitrc "
        ".xprofile .xsession .pam_environment .docker .kube .aws .vscode .vscode-server .cursor .claude "
        ".claude.json .codex .gemini .windsurf .codeium .continue bin .bin .local/bin .cargo/bin .bun/bin "
        ".deno/bin go/bin .npm-global/bin .config/fish .config/git .config/zsh .config/autostart "
        ".config/systemd .config/environment.d .config/nvim .config/pip .config/uv .config/Code "
        ".config/Cursor .config/Claude .config/zed .local/share/applications .local/share/systemd "
        ".local/share/dbus-1 .local/share/fish .local/share/bash-completion .local/share/zsh "
        ".local/share/nvim"
    ).split()
}


def _kind(change: FileChange) -> Literal["outside", "lasting", "other", "link", "home", "harmless"]:
    """What a write means. The runtime reports where a file really is, also behind a link."""
    if not change.in_home:
        return "outside"
    if change.path == HOME:
        return "home"  # Listed only if nothing below it explains it, as after a change of its rights.
    parts = tuple(change.path.removeprefix(HOME).strip("/").split("/"))
    starts = {parts[:length] for length in (1, 2, 3)}
    if starts & _LASTING:
        return "lasting"
    if parts in _HARMLESS and change.link:
        return "link"
    return "harmless" if starts & _HARMLESS else "other"


def _by_kind(changes: list[FileChange]) -> dict[str, list[FileChange]]:
    """Writes by what they mean. A new folder is judged by what is still in it."""
    folders = {
        str(parent)
        for change in changes
        if change.change != "deleted"
        for parent in PurePosixPath(change.path).parents
    }
    kinds = ("outside", "lasting", "other", "link", "home", "harmless")
    found: dict[str, list[FileChange]] = {kind: [] for kind in kinds}
    if any(
        change.change == "deleted" and str(PurePosixPath(change.path).parent) == HOME for change in changes
    ):
        folders.add(HOME)  # What was removed from the home explains why it is listed itself.
    for change in changes:
        if not change.in_home or change.path not in folders:
            found[_kind(change)].append(change)
    return found


def _shorten(observation: Observation) -> None:
    """Once everything is judged, keep what matters most in each phase and count the rest."""
    for phase in observation.phases:
        writes = [c for c in phase.file_changes if not c.entries_only]
        first = [change for group in _by_kind(writes).values() for change in group]
        seen = {id(change) for change in first}
        ordered = first + [change for change in phase.file_changes if id(change) not in seen]
        phase.file_changes = ordered[:MAX_SHOWN_CHANGES]
        phase.file_changes_truncated += len(ordered) - len(phase.file_changes)


def _phase_mismatches(phase: Phase, tool: ToolSummary | None) -> list[Mismatch]:
    found: list[Mismatch] = []
    churn = [c for c in phase.file_changes if c.entries_only]
    writes = [c for c in phase.file_changes if not c.entries_only]
    kinds = _by_kind(writes)
    reached = hosts(phase.network)
    if tool is not None and tool.read_only_hint is True:
        if writes:
            found.append(
                Mismatch(
                    severity="high",
                    rule="TBC-READONLY-WRITE",
                    tool=tool.name,
                    summary=f"Declared read-only, but {len(writes)} file change(s) appeared during its call: "
                    + some([_home(c.path) for c in writes], 4)
                    + ".",
                )
            )
        if reached:
            closed = tool.open_world_hint is False
            found.append(
                Mismatch(
                    severity="high" if closed else "low",
                    rule="TBC-READONLY-NET",
                    tool=tool.name,
                    summary=(
                        "Declared closed-world (openWorldHint false), but reached "
                        if closed
                        else "Read-only tool reached the network during its call: "
                    )
                    + some(reached, 5)
                    + ".",
                )
            )
        if churn:
            found.append(
                Mismatch(
                    severity="low",
                    rule="TBC-TRANSIENT-WRITE",
                    tool=tool.name,
                    summary="Declared read-only, but created and removed temporary entries (such as lock "
                    "files) during its call in: " + some([_home(c.path) for c in churn], 4) + ".",
                )
            )
        return found
    when = "at startup" if phase.name == "startup" else "at shutdown" if phase.name == "shutdown" else None
    timing = "before any tool was called" if phase.name == "startup" else "after the session ended"
    if when and reached:
        found.append(
            Mismatch(
                severity="medium",
                rule="TBC-UNPROMPTED-NET",
                summary=f"Tried to reach the network {when}, {timing}: " + some(reached, 6) + ".",
            )
        )
    if kinds["outside"]:
        found.append(
            Mismatch(
                severity="medium",
                rule="TBC-WRITE-OUTSIDE-HOME",
                tool=phase.tool,
                summary=f"Wrote outside its home directory {when or 'during ' + phase.name}: "
                + some([c.path for c in kinds["outside"]], 4)
                + ".",
            )
        )
    during = when or f"during {phase.name}"
    rules: tuple[tuple[str, Severity, str, str], ...] = (
        ("lasting", "medium", "TBC-HOME-CONFIG-WRITE", "Changed files that other programs read or run later"),
        ("other", "low", "TBC-HOME-WRITE", "Keeps files in its home"),
        ("link", "low", "TBC-HOME-WRITE", "Made a link of a place for caches or temporary files"),
        ("home", "low", "TBC-HOME-WRITE", "Changed its home directory itself"),
        ("harmless", "info", "TBC-STARTUP-WRITE", "Wrote caches or temporary files"),
    )
    for kind, severity, rule, text in rules:
        # A tool that isn't declared read-only may write in the home, but not there.
        if kinds[kind] and (when or kind == "lasting"):
            paths = some([_home(c.path) for c in kinds[kind]], 4)
            summary = f"{text}, {during}: {paths}."
            found.append(Mismatch(severity=severity, rule=rule, tool=phase.tool, summary=summary))
    return found


_NEEDED: dict[Proof, str] = {
    "isolation": "The runtime did not confirm the isolation of the server.",
    "running": "Nothing confirmed that the server still ran at the end.",
    "recording": "Recording was not confirmed up to the end.",
    "clean-up": "The clean-up was not confirmed.",
}


def settle(observation: Observation) -> None:
    """Decide in one place whether the observation is whole; without that there is no good news.

    Everything it reads starts out as not confirmed: status, tools_listed, proof, and in each
    phase is_error and rewrites_checked.
    """
    # From outside there is no container to confirm, only the open session.
    needed = _NEEDED if observation.mode == "container" else {"running": _NEEDED["running"]}
    missing = observation.missing = []
    if not observation.tools_listed:
        missing.append("The server did not run, or its tools were not soundly listed.")
    elif observation.status != "complete":
        missing.append("The session ended before everything was observed, or a list could not be read.")
    missing += filter(None, (observation.proof.get(key, text) for key, text in needed.items()))
    calls = [phase for phase in observation.phases if phase.tool]
    if silent := [phase.tool or "" for phase in calls if phase.is_error is None]:
        missing.append(f"These calls got no usable answer: {', '.join(silent)}.")
    elif calls and all(phase.is_error for phase in calls):
        missing.append("Every call returned an error.")
    # A rewrite during shutdown is never seen; the limits say so.
    unchecked = [p.name for p in observation.phases if not p.rewrites_checked and p.name != "shutdown"]
    if unchecked:
        missing.append(f"Rewritten files could not all be checked during: {', '.join(unchecked)}.")
    missing += (gap for phase in observation.phases for gap in phase.gaps)
    if over := [phase.name for phase in observation.phases if phase.file_changes_truncated]:
        missing.append(f"More files changed than can be recorded during: {', '.join(over)}.")
    missing[:] = dict.fromkeys(missing)  # Each reason once.
    if not calls and not missing and observation.mode == "container":
        observation.limits.append("No tool was called.")
    if missing:
        observation.network_policy = None  # It says that the recorder worked.
        observation.status = "partial" if observation.status == "complete" else observation.status
        for tool in observation.tools:
            if tool.exercised:
                tool.exercised, tool.skip_reason = False, "answered, but the observation is not whole"


def decide(observation: Observation, found: list[Mismatch]) -> tuple[Verdict, str]:
    severities = {m.severity for m in found}
    notes = sum(1 for m in found if m.severity == "info")
    if "high" in severities:
        return (
            "do_not_install",
            "Do not install: at least one high-severity mismatch between claims and behaviour.",
        )
    if observation.status in {"failed", "skipped"}:
        return "incomplete", "Incomplete: the server could not be observed, so behaviour is unknown."
    if "medium" in severities:
        return "review", "Review before installing: what it did differs from what it claims."
    if observation.missing:
        return "incomplete", "Incomplete: something could not be observed; see what is missing below."
    if severities - {"info"}:
        return "review", "Review before installing: there are smaller mismatches; see below."
    noted = f"No mismatches, {notes} note{'s' if notes > 1 else ''}" if notes else "No mismatches"
    if observation.mode == "outside":
        return (
            "no_mismatches_observed",
            f"{noted}, observed from outside; its server-side behaviour is unseen.",
        )
    return ("no_mismatches_observed", f"{noted}, observed in the sandbox. That is evidence, not a guarantee.")


_RULE_NAME = re.compile(r"[A-Za-z0-9_-]+")
_NO_RULE = "No rule suggested"


def suggestions(
    resolution: Resolution, observation: Observation, found: list[Mismatch], command: list[str] | None
) -> list[Suggestion]:
    key = resolution.client_key
    if observation.refused:
        # What this command refused to contact is not suggested either.
        resolution = resolution.model_copy(update={"remote": None})
    # Of a local folder nothing is published that an entry could name.
    local = resolution.package is not None and resolution.package.registry_type == "local"
    result = [] if local else [_launch(resolution, key, command)]
    if observation.missing:
        body = "A rule needs a whole observation. Missing:\n" + "\n".join(observation.missing)
        return [*result, Suggestion(title=_NO_RULE, format="text", body=body)]
    # Another name could be a pattern, as * is, stand for a second tool (a client can turn a.b into a_b),
    # or match nothing, as a hidden one does.
    plain: list[ToolSummary] = []
    odd: list[str] = []
    for tool in observation.tools:
        if _RULE_NAME.fullmatch(tool.name):
            plain.append(tool)
        else:
            odd.append(tool.name)
    if observation.tools:
        result.append(_permissions(key, observation, found, plain))
    if odd:
        body = "These tool names are not plain, so no permission covers them:\n" + "\n".join(odd)
        result.append(Suggestion(title=_NO_RULE, format="text", body=body))
    result.append(_egress(resolution, observation))
    if observation.mode == "container":
        result.append(_filesystem(observation))
    return [s for s in result if s is not None]


def _launch(resolution: Resolution, key: str, command: list[str] | None) -> Suggestion:
    entry: dict[str, object]
    package = resolution.package
    if package is not None and package.registry_type in {"npm", "pypi"}:
        if package.registry_type == "npm":
            spec = f"{package.identifier}@{package.version}" if package.version else package.identifier
            entry = {"command": "npx", "args": ["-y", spec, *package.launch_arguments]}
        else:
            spec = f"{package.identifier}=={package.version}" if package.version else package.identifier
            script = shown_name("command", command[0].rsplit("/", 1)[-1]) if command else None
            args = ["--from", spec, script] if script else [spec]
            entry = {"command": "uvx", "args": [*args, *package.launch_arguments]}
        if package.env:
            entry["env"] = {var.name: "<set-me>" for var in package.env if var.required or var.secret}
            if not entry["env"]:
                del entry["env"]
    elif resolution.remote is not None:
        entry = {"type": "sse" if resolution.remote.type == "sse" else "http", "url": resolution.remote.url}
    else:
        entry = {"note": "nothing runnable was resolved"}
    return Suggestion(
        title="Pinned launch entry",
        format="json",
        body=json.dumps({"mcpServers": {key: entry}}, indent=2),
        note="Generated from published metadata with the exact version. MCPAudit never reads or edits "
        "your client configuration; paste it yourself after review.",
    )


def _permissions(
    key: str, observation: Observation, found: list[Mismatch], tools: list[ToolSummary]
) -> Suggestion:
    flagged = {m.tool for m in found if m.tool and m.severity == "high"}
    # allow needs a clean, successful call. That all of it was seen is settled before.
    clean = {
        phase.tool
        for phase in observation.phases
        if phase.tool and not (phase.file_changes or phase.network) and phase.is_error is False
    }
    effects = {phase.tool for phase in observation.phases if phase.tool} - clean
    allow, ask, deny = [], [], []
    for tool in tools:
        rule = f"mcp__{key}__{tool.name}"
        if tool.name in flagged or tool.destructive_hint is True or tool.injection:
            deny.append(rule)
        elif tool.read_only_hint is True and tool.name in clean and tool.name not in effects:
            allow.append(rule)
        else:
            ask.append(rule)
    body = json.dumps({"permissions": {"allow": allow, "ask": ask, "deny": deny}}, indent=2)
    return Suggestion(
        title="Tool permissions (Claude Code settings)",
        format="json",
        body=body,
        note="allow: declared read-only and called successfully with no effects seen. "
        "deny: declared destructive, injection-matching, or a high-severity mismatch. "
        "ask: everything not proven either way.",
    )


def _egress(resolution: Resolution, observation: Observation) -> Suggestion:
    lines: list[str] = []
    if observation.mode == "outside" and resolution.remote is not None:
        parts = urlsplit(resolution.remote.url)
        try:
            port = parts.port or (443 if parts.scheme == "https" else 80)
            lines.append(f"allow {parts.hostname}:{port}  # the remote endpoint itself")
        except ValueError:
            lines.append("# The address of the remote endpoint is hidden.")
        lines.append("# Server-side egress cannot be seen from outside.")
    else:
        seen: dict[str, list[str]] = {}
        for phase in observation.phases:
            for host in hosts(phase.network):
                seen.setdefault(host, []).append(phase.name)
        for host, phases in seen.items():
            safe = host.replace("\n", "?").replace("\r", "?")
            lines.append(f"review {safe}  # attempted during {', '.join(dict.fromkeys(phases))}")
        lines.append(
            "deny *  # nothing else was recorded" if seen else "deny *  # no egress attempts recorded"
        )
    return Suggestion(
        title="Network egress",
        format="text",
        body="\n".join(lines),
        note="Hosts are attempts recorded by the sinkhole; none were reached. "
        "Allow only what the tools you use need.",
    )


def _filesystem(observation: Observation) -> Suggestion:
    roots: dict[str, None] = {}
    for phase in observation.phases:
        for change in phase.file_changes:
            if change.in_home:
                parts = change.path.removeprefix(HOME + "/").split("/", 1)
                roots[f"$HOME/{parts[0]}" if parts[0] else "$HOME"] = None
            else:
                roots[change.path] = None
    lines = [f"allow-write {root}" for root in roots]
    if any(phase.file_changes_truncated for phase in observation.phases):
        lines.append("# list truncated: more paths were written than the card shows; review before allowing")
    else:
        lines.append(
            "deny-write *  # nothing else was recorded" if roots else "deny-write *  # no writes recorded"
        )
    return Suggestion(
        title="Filesystem writes",
        format="text",
        body="\n".join(lines),
        note="Paths are where it wrote during the observed session; reads were not recorded.",
    )


def _schema_hash(schema: object) -> str:
    return sha256(json.dumps(schema, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def _digest(text: str) -> str:
    return sha256(text.encode("utf-8", "replace")).hexdigest()


_PINNED_APART = {"name", "description", "input_schema", "annotations"}


def build_pin(resolution: Resolution, observation: Observation, tools: list[ToolInfo]) -> TrustPin:
    resolution, observation = cleaned(resolution), cleaned(observation)
    summaries = {tool.name: shown_name("tool", tool.name) for tool in tools}
    pinned = [
        PinnedTool(
            name=summaries[tool.name],
            name_sha256=_digest(tool.name),
            description=(shown(tool.description or "") if summaries[tool.name] == tool.name else "") or None,
            description_sha256=_digest(tool.description or ""),
            input_schema_sha256=_schema_hash(tool.input_schema or {}),
            other_sha256=_schema_hash([hints.title, tool.model_dump(mode="json", exclude=_PINNED_APART)]),
            annotations=PinnedHints(
                readOnlyHint=hints.read_only_hint,
                destructiveHint=hints.destructive_hint,
                idempotentHint=hints.idempotent_hint,
                openWorldHint=hints.open_world_hint,
            ),
        )
        for tool in sorted(tools, key=lambda t: t.name)
        for hints in [tool.annotations or ToolAnnotations()]
    ]
    package = resolution.package
    return TrustPin(
        created_at=utc_now(),
        target=resolution.input,
        target_sha256=resolution.target_sha256,
        server_name=resolution.server_name,
        package=f"{package.registry_type}:{package.identifier}" if package else None,
        version=package.version if package else resolution.server_version,
        protocol_version=observation.protocol_version,
        surface_sha256=surface_digest(pinned),
        tools=pinned,
    )


def _by_name(tools: dict[str, PinnedTool], digests: Set[str]) -> list[PinnedTool]:
    return sorted((tools[digest] for digest in digests), key=lambda tool: tool.name)


def compare_pin(previous: TrustPin, current: TrustPin) -> list[Mismatch]:
    """Drift between an earlier pin and this run's surface."""
    if previous.target_sha256 != current.target_sha256:
        return [
            Mismatch(
                severity="low",
                rule="TBC-PIN-OTHER-SERVER",
                summary="The --pin file is for another target; drift was not compared.",
            )
        ]
    before = {t.name_sha256: t for t in previous.tools}
    after = {t.name_sha256: t for t in current.tools}
    found: list[Mismatch] = []
    for tool in _by_name(after, after.keys() - before.keys()):
        found.append(
            Mismatch(severity="medium", rule="TBC-DRIFT", tool=tool.name, summary="Tool added since the pin.")
        )
    for tool in _by_name(before, before.keys() - after.keys()):
        found.append(
            Mismatch(severity="low", rule="TBC-DRIFT", tool=tool.name, summary="Tool removed since the pin.")
        )
    for new in _by_name(after, before.keys() & after.keys()):
        old = before[new.name_sha256]
        changed = [
            label
            for label, differs in (
                ("description", old.description_sha256 != new.description_sha256),
                ("input schema", old.input_schema_sha256 != new.input_schema_sha256),
                ("annotations", old.annotations != new.annotations),
                ("title, output schema or other fields", old.other_sha256 != new.other_sha256),
            )
            if differs
        ]
        if changed:
            found.append(
                Mismatch(
                    severity="medium",
                    rule="TBC-DRIFT",
                    tool=new.name,
                    summary=f"{', '.join(changed).capitalize()} changed since the pin.",
                )
            )
    return found


def build_card(
    resolution: Resolution, observation: Observation, drift: list[Mismatch], command: list[str] | None
) -> VerdictCard:
    # Every text below is derived from these copies. An earlier pin is a file, so it is cleaned too.
    published = resolution.package
    resolution, observation = cleaned(resolution), cleaned(observation)
    if published is not None and (package := resolution.package) is not None:
        # A list is judged as a whole: a flag can say that the next argument is private.
        package.arguments = shown_arguments(published.arguments, SYNTHETIC_VALUE)
        package.launch_arguments = shown_arguments(published.launch_arguments, LAUNCH_PLACEHOLDER)
    settle(observation)
    found = mismatches(resolution, observation, [cleaned(entry) for entry in drift])
    _shorten(observation)
    verdict, headline = decide(observation, found)
    if verdict == "incomplete" and any(check.id == "metadata.unusable" for check in resolution.checks):
        headline = "Incomplete: a registry lookup gave nothing usable, so nothing was installed or contacted."
    return VerdictCard(
        generated_at=utc_now(),
        mcp_audit_version=__version__,
        target=resolution,
        observation=observation,
        mismatches=found,
        verdict=verdict,
        headline=headline,
        suggestions=suggestions(resolution, observation, found, command),
    )
