"""One entry per server name, with every place that name was seen.

Names are compared exactly. Nothing else can show that two entries are the same
server: a package, an image or a script path is shared by unrelated servers, and
redacted values look alike. So one entry can stand for two servers of the same
name, and one server under two names gets two entries. When a running process
has the package or program name that a configured entry starts, its entry says
which one it may be. An entry never holds a command line.
"""

from __future__ import annotations

from pathlib import PurePath

from mcp_audit.models import ServerConfig
from mcp_audit.redaction import redact_text, report_path
from mcp_audit.sightings import Sighting, launch_names
from mcp_audit.source_models import MayBe, MergedServer, SourceRef


def merge_sources(
    servers: list[ServerConfig], sightings: list[Sighting], *, complete: bool = True
) -> list[MergedServer]:
    """Group configured servers and sightings by exact name, ordered by name.

    ``complete`` is False when some source was left out or not read; a missing name
    then speaks only for the sources that were read.
    """
    groups: dict[object, MergedServer] = {}
    started_as: dict[str, dict[str, bool]] = {}  # program name: entries, and whether all are off
    for server in servers:
        ref = SourceRef(
            kind=server.client.value,
            location=report_path(server.config_path),
            profile=server.profile,
            enabled=server.enabled,
        )
        name = redact_text(server.name)
        groups.setdefault(server.name, MergedServer(name=name)).sources.append(ref)
        off = server.enabled is False
        for launch in launch_names([server.command or "", *server.args]):
            entries = started_as.setdefault(launch, {})
            entries[name] = off and entries.get(name, True)
    for index, sighting in enumerate(sightings):
        # Two hidden names are not known to be one.
        key = index if "<redacted>" in sighting.name else sighting.name
        refs = groups.setdefault(key, MergedServer(name=sighting.name)).sources
        ref = SourceRef(kind=sighting.origin, host_managed=sighting.host_managed, enabled=sighting.enabled)
        same = next((old for old in refs if old.model_copy(update={"count": 1}) == ref), None)
        if same is None:
            refs.append(ref)
        else:
            same.count += 1
    for entry in groups.values():
        named = [ref for ref in entry.sources if ref.kind != "process"]
        entry.running = len(named) < len(entry.sources)
        entry.configured = any(ref.enabled is not False for ref in named)
        if entry.running and not entry.configured:
            if not named:
                entries = started_as.get(entry.name, {})
                entry.may_be = [MayBe(name=name, switched_off=entries[name]) for name in sorted(entries)]
            if named:
                entry.note = "switched_off"
            elif not entry.may_be:
                entry.note = "no_source" if complete else "sources_incomplete"
    return sorted(groups.values(), key=lambda entry: (entry.name.lower(), entry.name))


_NOTES = {
    "no_source": "no source has this name",
    "sources_incomplete": "in no source that was read",
    "switched_off": "switched off in every read source that has this name",
}


def describe(entry: MergedServer) -> str:
    """One terminal line. Config files show their file name only."""
    places = ", ".join(_place(ref) for ref in entry.sources)
    if entry.may_be:
        names = ", ".join(
            f"`{item.name}`" + (", which is switched off" if item.switched_off else "")
            for item in entry.may_be
        )
        return f"{entry.name}: {places}  [may be {names}]"
    return f"{entry.name}: {places}" + (f"  [running, {_NOTES[entry.note]}]" if entry.note else "")


def _place(ref: SourceRef) -> str:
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
