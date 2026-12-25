"""Codex MCP server discoverer (config.toml and *.config.toml in CODEX_HOME or ~/.codex).

Servers live in ``[mcp_servers.<name>]`` tables. A ``*.config.toml`` file is a
profile: it applies only when Codex is started with that profile, so its
servers are marked as not always on. Codex merges a profile over the main file,
so each profile entry is read the same way here. Only names, commands and key
names are kept; environment and header values are never stored.
"""

from __future__ import annotations

import os
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

from mcp_audit.discovery._config import record_issue
from mcp_audit.discovery._entry import parse_server_map
from mcp_audit.discovery.base import ConfigDiscoverer, ConfigParseError
from mcp_audit.models import ClientType, ServerConfig
from mcp_audit.redaction import redact_text

MAX_PROFILE_FILES = 64
SYSTEM_FOLDER = Path("/etc/codex")
_PROFILE_SUFFIX = ".config.toml"


def codex_home() -> Path:
    """``CODEX_HOME`` when it is set, as Codex does it."""
    return Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")


def _present(path: Path) -> bool:
    """True also for a file in a folder that cannot be opened: nobody knows what it holds."""
    try:
        path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        pass
    return True


def _project_folders(start: Path) -> list[Path]:
    """The folders whose .codex Codex can use: from the start up to the Git root."""
    folders = [start, *start.parents]
    nearest = next((i for i, folder in enumerate(folders) if _present(folder / ".git")), 0)
    # Some Codex versions pass over a .git folder without HEAD, so look as far as either rule goes.
    real = (i for i, f in enumerate(folders) if (f / ".git").is_file() or _present(f / ".git" / "HEAD"))
    return folders[: max(nearest, next(real, 0)) + 1]


def unread_layers(project: Path) -> list[Path]:
    """Present Codex files that can switch its servers off and that are not read here."""
    home = codex_home()
    layers = [SYSTEM_FOLDER / name for name in ("config.toml", "requirements.toml", "managed_config.toml")]
    if sys.platform == "win32":
        layers.append(home / "managed_config.toml")
    # A linked project folder has other parents than the folder it leads to.
    for start in (project, Path(os.path.realpath(project))):
        layers += [folder / ".codex" / "config.toml" for folder in _project_folders(start)]
    found = {_place(path): path for path in reversed(layers) if _present(path)}
    found.pop(_place(home / "config.toml"), None)
    return list(reversed(found.values()))


def _place(path: Path) -> Path:
    """The path with only the folder above .codex resolved.

    A project's .codex, or the file in it, can be a link to the main one. Codex then
    reads the main file once more, over the profile, so it is not the same place.
    """
    return Path(os.path.realpath(path.parent.parent), path.parent.name, path.name)


def profile_name(path: Path) -> str | None:
    """The profile a config file stands for, or None for the main file."""
    name = path.name
    if name.endswith(_PROFILE_SUFFIX) and len(name) > len(_PROFILE_SUFFIX):
        return name[: -len(_PROFILE_SUFFIX)]
    return None


_ENV_NAME_FIELDS = ("bearer_token_env_var", "env_http_headers", "env_vars", "http_headers_helper_env_vars")


NAME_WITHHELD = "(name withheld)"


def _safe_name(name: str) -> str:
    """People paste secrets where a variable name belongs, so only a plain name is shown."""
    plain = re.fullmatch(r"[A-Z_][A-Z0-9_]*", name) and (len(name) < 20 or "_" in name)
    return name if plain and redact_text(name) == name else NAME_WITHHELD


def _env_names(value: object) -> list[object]:
    """Names in one name, a list of names or ``{name = "X"}`` tables, or a header-to-name table."""
    if isinstance(value, dict):
        return list(value.values())
    if isinstance(value, list):
        return [item.get("name") if isinstance(item, dict) else item for item in value]
    return [value]


def _server_table(text: str, path: Path) -> dict[str, Any]:
    try:
        table = tomllib.loads(text).get("mcp_servers", {})
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        # Parser messages can quote the source line, so keep only the type.
        raise ConfigParseError(str(path), ClientType.CODEX, f"invalid TOML: {type(exc).__name__}") from exc
    if not isinstance(table, dict):
        raise ConfigParseError(str(path), ClientType.CODEX, "mcp_servers is not a table")
    return table


def _merged(base: object, over: object) -> object:
    """Codex's own rule: tables merge key by key, any other value is replaced."""
    if not isinstance(base, dict) or not isinstance(over, dict):
        return over
    return {**base, **{key: _merged(base.get(key), value) for key, value in over.items()}}


def parse_codex_text(
    text: str,
    path: Path,
    parse_errors: list[ConfigParseError] | None = None,
    *,
    main: dict[str, Any] | None = None,
) -> list[ServerConfig]:
    """Parse one Codex TOML file; a bad entry is reported and its siblings kept.

    ``main`` is the server table of the main file for a profile, or None when that
    file cannot be read: nobody then knows what is switched off, so the profile's
    servers count as off.
    """
    profile = profile_name(path)
    table = _server_table(text, path)
    if profile:
        table = {name: _merged((main or {}).get(name), entry) for name, entry in table.items()}
    entries: dict[str, Any] = {}
    updates: dict[str, dict[str, Any]] = {}
    env_names: dict[str, list[str]] = {}
    for name, raw in table.items():
        if not isinstance(raw, dict):
            entries[name] = raw  # reported as malformed by parse_server_map
            continue
        entry = {key: raw[key] for key in ("command", "args", "env", "url") if key in raw}
        headers = [raw[key] for key in ("http_headers", "env_http_headers") if key in raw]
        if headers:
            # Only the header names are kept. A value that is not a table is reported by parse_server_map.
            odd = [item for item in headers if not isinstance(item, dict)]
            entry["headers"] = odd[0] if odd else {key: None for item in headers for key in item}
        entries[name] = entry
        fields = {key: _env_names(raw[key]) for key in _ENV_NAME_FIELDS if key in raw}
        env_names[name] = [_safe_name(i) for found in fields.values() for i in found if isinstance(i, str)]
        bad = [key for key, found in fields.items() if not all(isinstance(item, str) for item in found)]
        updates[name] = {"profile": profile} if profile else {}
        if "cwd" in raw:
            updates[name]["launch_blocker"] = "cwd"
        if "enabled" in raw:
            # A switch that cannot be read counts as off, so nothing starts on a guess.
            updates[name]["enabled"] = raw["enabled"] is True
            if not isinstance(raw["enabled"], bool):
                bad.append("enabled (treated as off)")
        if profile and main is None:
            updates[name]["enabled"] = False
        if bad:
            record_issue(
                ConfigParseError(
                    str(path),
                    ClientType.CODEX,
                    f"unexpected value for {', '.join(bad)}",
                    finding_type="malformed_server_entry",
                    server_name=name,
                ),
                parse_errors,
            )
    servers = parse_server_map(entries, str(path), ClientType.CODEX, parse_errors, map_pointer="/mcp_servers")
    out: list[ServerConfig] = []
    for server in servers:
        env_keys = list(dict.fromkeys([*server.env_keys, *env_names[server.name]]))
        out.append(server.model_copy(update={**updates[server.name], "env_keys": env_keys}))
    return out


class CodexDiscoverer(ConfigDiscoverer):
    """Discovers MCP servers from Codex's main config and its profile files."""

    _main: dict[str, Any] | None = None  # the main server table, read once for all profiles
    _main_read = False

    def __init__(self) -> None:
        super().__init__()
        self.custom_roots: list[Path] = []  # files that change where Codex looks for project files

    def config_paths(self) -> list[Path]:
        home = codex_home()
        profiles: list[Path] = []
        try:
            for name in sorted(os.listdir(home)):
                if profile_name(Path(name)) is None:
                    continue
                shown = os.fsencode(name).decode("utf-8", "replace")
                if shown == name:
                    profiles.append(home / name)
                else:
                    reason = "file name is not valid UTF-8; file not read"
                    self.skipped.append(ConfigParseError(str(home / shown), ClientType.CODEX, reason))
        except FileNotFoundError:
            pass
        except OSError as exc:
            reason = f"folder cannot be listed, profile files not read: {type(exc).__name__}"
            self.skipped.append(ConfigParseError(str(home), ClientType.CODEX, reason))
        if (extra := len(profiles) - MAX_PROFILE_FILES) > 0:
            reason = f"{extra} profile files over the {MAX_PROFILE_FILES} limit not read"
            self.skipped.append(ConfigParseError(str(home), ClientType.CODEX, reason))
        return [home / "config.toml", *profiles[:MAX_PROFILE_FILES]]

    def parse(self, path: Path, parse_errors: list[ConfigParseError] | None = None) -> list[ServerConfig]:
        from mcp_audit.review_discovery import _read_bounded

        # Read errors go to review_sources, which reports each one.
        text = _read_bounded(path, explicit=False, structure=False)
        if profile_name(path) and not self._main_read:
            main_path, self._main_read = path.parent / "config.toml", True
            try:
                self._main = _server_table(
                    _read_bounded(main_path, explicit=False, structure=False), main_path
                )
            except FileNotFoundError:
                self._main = {}
            except (OSError, ValueError, ConfigParseError):
                pass  # reported when the main file itself is read
        servers = parse_codex_text(text, path, parse_errors, main=self._main)
        if "project_root_markers" in tomllib.loads(text):
            self.custom_roots.append(path)
        return servers
