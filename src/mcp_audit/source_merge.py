"""One entry per server name, with every place that name was seen.

Names are compared exactly. Nothing else can show that two entries are the same
server: a package, an image or a script path is shared by unrelated servers, and
redacted values look alike. So one entry can stand for two servers of the same
name, and one server under two names gets two entries. An entry carries names,
source kinds and places, never a command line.
"""

from __future__ import annotations

from pathlib import PurePath

from mcp_audit.models import ServerConfig
from mcp_audit.redaction import redact_text
from mcp_audit.sightings import Sighting
from mcp_audit.source_models import UNNAMED, MergedServer, SourceRef


def merge_sources(servers: list[ServerConfig], sightings: list[Sighting]) -> list[MergedServer]:
    """Group configured servers and sightings by exact name. Ordered by name for stable output."""
    groups: dict[object, tuple[str, list[SourceRef]]] = {}
    for server in servers:
        ref = SourceRef(
            kind=server.client.value,
            location=redact_text(server.config_path),
            profile=server.profile,
            enabled=server.enabled,
        )
        groups.setdefault(server.name, (redact_text(server.name), []))[1].append(ref)
    for index, sighting in enumerate(sightings):
        key: object = sighting.name
        if sighting.name == UNNAMED:
            key = (UNNAMED,)  # never the entry of a configured server that has this name
        elif "<redacted>" in sighting.name:
            key = index  # two hidden names are not known to be one
        refs = groups.setdefault(key, (sighting.name, []))[1]
        ref = SourceRef(kind=sighting.origin, host_managed=sighting.host_managed)
        same = next((r for r in refs if (r.kind, r.host_managed) == (ref.kind, ref.host_managed)), None)
        if same is None:
            refs.append(ref)
        else:
            same.count += 1
    merged = [
        MergedServer(
            name=name,
            sources=refs,
            configured=any(ref.kind != "process" for ref in refs),
            running=any(ref.kind == "process" for ref in refs),
        )
        for name, refs in groups.values()
    ]
    return sorted(merged, key=lambda entry: (entry.name.lower(), entry.name))


def running_message(entry: MergedServer) -> str:
    if entry.name == UNNAMED:
        count = sum(ref.count for ref in entry.sources)
        return (
            f"{count} running processes mention MCP in a form that was not recognized. Some may be servers "
            "that no settings file names."
        )
    if entry.configured:
        return f"Server '{entry.name}' is running, but every source that names it has it switched off."
    return (
        f"Server '{entry.name}' is running, but no source read in this run has exactly that name. It may be "
        "configured under another name."
    )


def describe_source(ref: SourceRef) -> str:
    """One short label per source, for terminal lines. Config files show their file name only."""
    label = ref.kind
    if ref.count > 1:
        label += f" x{ref.count}"
    if ref.profile:
        label += f" (profile {ref.profile}, not always on)"
    if ref.enabled is False:
        label += " (disabled)"
    if ref.location:
        label += f" [{PurePath(ref.location).name}]"
    return label
