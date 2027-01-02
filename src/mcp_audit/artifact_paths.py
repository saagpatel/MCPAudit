"""Preflight CLI artifact destinations before any report file is written."""

import errno
import os
import stat
from collections.abc import Iterable, Iterator
from pathlib import Path

import click

from mcp_audit.terminal_text import strip_controls


def _identity(path: Path) -> tuple[Path, tuple[int, int] | None]:
    resolved = path.resolve()
    try:
        info = resolved.stat()
    except FileNotFoundError:
        return resolved, None
    return resolved, (info.st_dev, info.st_ino)


# What the clients call their settings, and the folders that hold them. No report is called so.
_SETTINGS_NAMES = {
    ".claude.json",
    ".mcp.json",
    "claude_desktop_config.json",
    "managed-mcp.json",
    "managed-settings.json",
    "mcp.json",
    "mcp_config.json",
    "settings.json",
    "settings.local.json",
}
_SETTINGS_FOLDERS = {".claude", ".codex", ".cursor", ".vscode"}  # files directly in them
_EXTENSION_FOLDERS = {"claude extensions", "claude extensions settings"}  # everything below them


def _places(path: Path) -> Iterator[Path]:
    """Every path that leads to the output: the one given, and a new one after each link on the way.

    The last one is the file itself. Goes step by step, as the system does, because a folder can be a
    link, too. A folder that is not there yet counts as an ordinary one: a command may still make it.
    """
    given = path.absolute()
    yield Path(os.path.normpath(given))
    place, rest, links = Path(given.anchor), list(reversed(given.parts[1:])), 0
    while rest:
        if (part := rest.pop()) == "..":
            place = place.parent
            continue
        step = place / part
        if not step.is_symlink():
            place = step
            continue
        if (links := links + 1) > 40:
            raise OSError(errno.ELOOP, "too many links")
        target = step.readlink()
        if target.is_absolute():
            place = Path(target.anchor)
        rest.extend(reversed(target.parts[1:] if target.is_absolute() else target.parts))
        yield Path(os.path.normpath(place.joinpath(*reversed(rest))))
    yield place


def _named_like_settings(place: Path, *, pins: bool = False) -> bool:
    """``pins``: no client keeps YAML settings directly in its folder, so a pin file may lie there."""
    name = place.name.casefold()
    folders = [part.casefold() for part in place.parent.parts]
    return (
        name in _SETTINGS_NAMES
        or name.endswith((".toml", ".code-workspace"))
        or (folders[-1] in _SETTINGS_FOLDERS and not (pins and name.endswith((".yaml", ".yml"))))
        or not _EXTENSION_FOLDERS.isdisjoint(folders)
    )


def _known_settings() -> Iterator[Path]:
    """Fixed places where clients keep settings under a name a report could have behind a link."""
    from mcp_audit.discovery.claude_desktop import _config_paths_for_platform
    from mcp_audit.discovery.vscode import _settings_paths

    home, project = Path.home(), Path.cwd()
    codex = Path(os.environ.get("CODEX_HOME") or home / ".codex")  # 2.x does not read Codex
    for place in _config_paths_for_platform():  # and Claude Desktop's other two files
        yield from (place, place.with_name("config.json"), place.with_name("developer_settings.json"))
    claude = [Path(os.environ["CLAUDE_CONFIG_DIR"])] if os.environ.get("CLAUDE_CONFIG_DIR") else []
    for folder in (home / ".claude", project / ".claude", *claude):
        yield from (folder / "settings.json", folder / "settings.local.json")
    yield from (folder / ".claude.json" for folder in claude)
    for folder in (home, project):
        yield from (folder / ".cursor" / "mcp.json", folder / ".vscode" / "mcp.json")
    yield from (home / ".claude.json", project / ".mcp.json", codex / "config.toml")
    yield home / ".codeium" / "windsurf" / "mcp_config.json"
    yield from (codex / "auth.json", home / ".cursor" / "cli-config.json")
    yield project / ".vscode" / "settings.json"
    for place in _settings_paths():  # VS Code's user folder, and Cursor's beside it
        yield from (place, place.with_name("mcp.json"))
        yield place.parents[1].with_name("Cursor") / "User" / place.name


def _is_known_settings(path: Path, rewritten: bool) -> bool:
    """Whether the output is the same file as one of those, whatever path or name leads to it.

    Only asks the system what each place is; nothing is opened and no folder is listed.
    """
    try:
        here = path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return False
    if not rewritten and here.st_nlink > 1 and stat.S_ISREG(here.st_mode):
        return False  # refuse_hard_links names that, for every command that writes into the file
    for known in _known_settings():
        try:
            there = known.stat()
        except OSError:
            continue
        if (here.st_dev, here.st_ino) == (there.st_dev, there.st_ino):
            return True
    return False


def _unverified(flag: str, exc: Exception) -> click.BadParameter:
    return click.BadParameter(
        f"Cannot verify output path: {type(exc).__name__}; no report written", param_hint=flag
    )


def _is_link(path: Path) -> bool:
    """Whether the last name is a link. What comes before it may hold folders that do not exist yet."""
    return (path.parent.resolve() / path.name).is_symlink()


def refuse_client_configs(outputs: Iterable[tuple[str, Path]], *, rewritten: bool = False) -> None:
    """A report never replaces a settings file of a client, also not one that this run does not read.

    Goes by the names on the way to the output, and by whether it is the same file as a settings
    file in a place that clients are known to use. No file is opened.
    ``rewritten`` is for watch, whose own new file exists by the next scan.
    """
    for flag, path in outputs:
        try:
            places = list(_places(path))
            there = rewritten or places[-1].exists() or _is_link(path)
            refused = (
                there and any(map(_named_like_settings, places)) or _is_known_settings(places[-1], rewritten)
            )
        except (OSError, RuntimeError, ValueError) as exc:
            raise _unverified(flag, exc) from None
        if refused:
            raise click.BadParameter(
                f"Output {strip_controls(str(path))} is named like a settings file "
                f"of an MCP client, or is one, "
                f"and it {'would be written again and again' if rewritten else 'exists'}; nothing written. "
                "Choose another name.",
                param_hint=flag,
            )


def refuse_settings_as_pin_file(path: Path, config: Path | None = None) -> None:
    """A pin file is no settings file of a client, nor the config that is read.

    One that is there counts by what it holds, because people keep pins in a folder of a client, too.
    The places that clients are known to use stay closed, whatever is in them. A link may lead to pins
    that are kept elsewhere, but to nothing else: that would be copied into the new pin file.
    """
    from mcp_audit.pinning import holds_only_pins

    try:
        places = list(_places(path))
        refused = _is_known_settings(places[-1], True) or (
            any(_named_like_settings(place, pins=True) for place in places)
            and not holds_only_pins(places[-1])
        )
        there = places[-1].exists()
        read = there and config is not None and config.exists() and config.samefile(places[-1])
        stray = there and _is_link(path) and not holds_only_pins(places[-1])
    except (OSError, RuntimeError, ValueError) as exc:
        raise click.BadParameter(
            f"Cannot verify the pin file path: {type(exc).__name__}; no pins were changed.",
            param_hint="--pin-file",
        ) from None
    if refused:
        problem = "is a settings file of an MCP client, or is named like one and holds no readable pins"
    elif read:
        problem = "is the file given as --config"
    elif stray:
        problem = "is a link to a file that holds something other than pins"
    else:
        return
    raise click.BadParameter(
        f"{strip_controls(str(path))} {problem}. No pins were changed. Choose another name.",
        param_hint="--pin-file",
    )


def refuse_linked_usual_card(card: Path) -> None:
    """The usual card is written without being asked where, also in a folder that somebody else made."""
    if card == Path("checkup.html") and card.is_symlink():
        raise click.BadParameter(
            "checkup.html is a link here, so nothing was written. Remove it, or name another file.",
            param_hint="--card",
        )


def refuse_hard_links(outputs: Iterable[tuple[str, Path | None]]) -> None:
    """For a command that writes into an existing file: its other names, maybe settings, would change."""
    for flag, path in outputs:
        if path is None:
            continue
        try:
            info = list(_places(path))[-1].stat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, RuntimeError, ValueError) as exc:
            raise _unverified(flag, exc) from None
        if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
            raise click.BadParameter(
                f"Output {strip_controls(str(path))} is one file under several names "
                "(hard links), and writing "
                "would change all of them; nothing written. Choose another name.",
                param_hint=flag,
            )


def validate_artifact_paths(outputs: Iterable[tuple[str, Path | None]], inputs: Iterable[Path]) -> None:
    """Reject input/output and output/output aliases, including hard links, and settings of a client."""
    destinations = [(flag, path) for flag, path in outputs if path is not None]
    if not destinations:
        return
    try:
        protected = [(_identity(path), "an input file") for path in inputs]
    except (OSError, RuntimeError) as exc:
        raise click.BadParameter(
            f"Cannot verify input paths: {type(exc).__name__}", param_hint=destinations[0][0]
        ) from None
    for flag, path in destinations:
        try:
            resolved, inode = _identity(path)
        except (OSError, RuntimeError) as exc:
            raise click.BadParameter(
                f"Cannot verify output path: {type(exc).__name__}", param_hint=flag
            ) from None
        for (other_path, other_inode), label in protected:
            if resolved == other_path or (inode is not None and inode == other_inode):
                raise click.BadParameter(
                    strip_controls(f"Output {path} aliases {label}; no artifacts written."),
                    param_hint=flag,
                )
        protected.append(((resolved, inode), f"artifact destination {flag}"))
    refuse_client_configs(destinations)
