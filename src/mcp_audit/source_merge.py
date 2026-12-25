"""One entry per server, however many places it was seen.

Configured servers (``ServerConfig``) and sightings are grouped when they share
a launch key or a normalized name (``a-b`` and ``a_b`` are one name). Every
value used here is redacted first, and an entry carries only names, source
kinds and places, never a command line.
"""

from __future__ import annotations

from collections import Counter
from pathlib import PurePath

from mcp_audit.models import ServerConfig
from mcp_audit.redaction import redact_argv, redact_text, redact_url
from mcp_audit.sightings import GENERIC_TOKENS, Sighting
from mcp_audit.source_identity import normalize_name, relaxed_name, signature
from mcp_audit.source_models import MergedServer, SourceRef

MAX_ENTRIES = 2_000


class _Union:
    def __init__(self, size: int) -> None:
        self.parent = list(range(size))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def _config_key(server: ServerConfig) -> str | None:
    if server.url:
        safe = redact_url(server.url)
        return None if safe == "<redacted>" else signature(None, [], safe)
    if not server.command:
        return None
    argv = [str(item) for item in redact_argv([server.command, *server.args])]
    key = signature(argv[0], argv[1:], None)
    return None if key.removeprefix("cmd:") in GENERIC_TOKENS else key


def merge_sources(servers: list[ServerConfig], sightings: list[Sighting]) -> list[MergedServer]:
    """Group configured servers and sightings. Ordered by name for stable output."""
    items: list[tuple[str, str | None, SourceRef]] = []
    for server in servers:
        ref = SourceRef(
            kind=server.client.value,
            location=redact_text(server.config_path),
            profile=server.profile,
            enabled=server.enabled,
        )
        items.append((redact_text(server.name), _config_key(server), ref))
    for sighting in sightings:
        ref = SourceRef(kind=sighting.origin, host_managed=sighting.host_managed)
        items.append((sighting.name, sighting.match_key, ref))
    union = _Union(len(items))
    by_key: dict[str, int] = {}
    by_name: dict[str, int] = {}
    relaxed_config: dict[str, int] = {}
    for i, (name, _key, ref) in enumerate(items):
        if ref.kind != "process" and len(relaxed_name(name)) >= 3:
            relaxed_config.setdefault(relaxed_name(name), i)
    for i, (name, key, ref) in enumerate(items):
        for table, value in ((by_key, key), (by_name, normalize_name(name) or None)):
            if value:
                if value in table:
                    union.union(table[value], i)
                else:
                    table[value] = i
        # A running `github-mcp-server` is the configured `github`.
        if ref.kind == "process" and relaxed_name(name) in relaxed_config and len(relaxed_name(name)) >= 3:
            union.union(relaxed_config[relaxed_name(name)], i)
    groups: dict[int, list[int]] = {}
    for i in range(len(items)):
        groups.setdefault(union.find(i), []).append(i)
    merged: list[MergedServer] = []
    for members in groups.values():
        names = [items[i][0] for i in members]
        refs = [items[i][2] for i in members]
        counts = Counter(names)
        configured_names = {items[i][0] for i in members if items[i][2].kind != "process"}
        canonical = sorted(counts, key=lambda n: (-counts[n], n not in configured_names, len(n), n))[0]
        unique_refs: list[SourceRef] = []
        for ref in refs:
            if ref not in unique_refs:
                unique_refs.append(ref)
        merged.append(
            MergedServer(
                name=canonical,
                aliases=sorted(set(names) - {canonical}),
                sources=unique_refs,
                configured=any(r.kind != "process" for r in refs),
                running=any(r.kind == "process" for r in refs),
            )
        )
    merged.sort(key=lambda m: (m.name.lower(), m.name))
    return merged[:MAX_ENTRIES]


def describe_source(ref: SourceRef) -> str:
    """One short label per source, for terminal lines. Config files show their file name only."""
    label = ref.kind
    if ref.profile:
        label += f" (profile {ref.profile}, not always on)"
    if ref.enabled is False:
        label += " (disabled)"
    if ref.location:
        label += f" [{PurePath(ref.location).name}]"
    return label
