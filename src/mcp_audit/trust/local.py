"""`local:PATH`: copy a Python project folder for a sealed run, never mount it.

The folder is only read. Secret-looking files and folders are never opened, so
they cannot reach the image. A symlink that leaves the folder refuses the whole
run. Nothing here executes the project: dependencies and the start command come
from its `pyproject.toml` as data.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import tarfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILES = 5000
MAX_BYTES = 20 * 1024 * 1024
ARCHIVE_ROOT = "srv/app"

_SKIP_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules", "__pycache__", ".mypy_cache",
        ".pytest_cache", ".ruff_cache", ".tox", ".nox", ".aws", ".ssh", ".gnupg", ".docker", ".kube",
    }
)  # fmt: skip
_SKIP_FILES = re.compile(
    r"""^(
      \.env.*|\.envrc|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.DS_Store|
      .*\.(pem|key|p12|pfx|jks|keystore|ppk|gpg|asc|kdbx)|
      id_(rsa|dsa|ecdsa|ed25519).*|
      (credentials|secrets?)(\..*)?|.*service[-_]?account.*\.json|.*\.env
    )$""",
    re.IGNORECASE | re.VERBOSE,
)
_REQUIREMENT = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9._,\s-]+\])?\s*"
    r"(?:(?:[<>=!~]=?|===)\s*[A-Za-z0-9.*+!_-]+\s*,?\s*)*"
    r"(?:;[^@#\n]*)?$"
)
_ENTRY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_.]*$")


class LocalError(ValueError):
    """The folder cannot be copied safely; nothing was started."""


@dataclass
class LocalProject:
    name: str
    version: str | None
    dependencies: list[str]
    scripts: dict[str, str]
    description: str | None = None
    # A top-level server.py (the layout mcpforge writes) can start without a console script.
    server_py: bool = False


@dataclass
class LocalArchive:
    tar: bytes
    files: int
    size: int
    skipped: list[str] = field(default_factory=list)


def is_secret_name(name: str, is_dir: bool = False) -> bool:
    return name in _SKIP_DIRS if is_dir else bool(_SKIP_FILES.match(name))


def resolve_folder(raw: str) -> Path:
    folder = Path(raw).expanduser()
    try:
        resolved = folder.resolve(strict=True)
    except OSError:
        raise LocalError(f"{raw!r} is not a folder that exists.") from None
    if not resolved.is_dir():
        raise LocalError(f"{raw!r} is not a folder.")
    return resolved


def read_project(folder: Path) -> LocalProject:
    """Read pyproject.toml as data. Only the standard `[project]` table is supported."""
    path = folder / "pyproject.toml"
    if not path.is_file() or path.is_symlink():
        raise LocalError(
            "No pyproject.toml in the folder. Only Python projects with a [project] table are supported "
            "in this version (no TypeScript, no setup.py-only projects)."
        )
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise LocalError("pyproject.toml could not be read.") from None
    project = data.get("project")
    if not isinstance(project, dict) or not isinstance(project.get("name"), str):
        raise LocalError("pyproject.toml has no [project] name.")
    raw_deps = project.get("dependencies", [])
    if not isinstance(raw_deps, list) or not all(isinstance(d, str) for d in raw_deps):
        raise LocalError("[project] dependencies must be a list of strings.")
    dependencies: list[str] = []
    for dep in raw_deps:
        if "@" in dep or dep.lstrip().startswith("-") or not _REQUIREMENT.fullmatch(dep.strip()):
            raise LocalError(f"Dependency {dep!r} is not a plain name with version limits; not installing.")
        dependencies.append(dep.strip())
    raw_scripts = project.get("scripts", {})
    scripts = {
        str(k): str(v)
        for k, v in (raw_scripts.items() if isinstance(raw_scripts, dict) else [])
        if _ENTRY.fullmatch(str(v))
    }
    version = project.get("version")
    description = project.get("description")
    return LocalProject(
        name=project["name"],
        version=version if isinstance(version, str) else None,
        dependencies=dependencies,
        scripts=scripts,
        description=description if isinstance(description, str) else None,
        server_py=(folder / "server.py").is_file() and not (folder / "server.py").is_symlink(),
    )


def start_command(project: LocalProject) -> list[str]:
    """The command that starts the project inside the run image, from its console script."""
    if not project.scripts:
        if project.server_py:
            # The mcpforge layout: server.py defines a FastMCP object named `mcp`.
            program = (
                f"import sys;sys.path[:0]=['/{ARCHIVE_ROOT}'];import server;server.mcp.run(transport='stdio')"
            )
            return ["/srv/venv/bin/python", "-c", program]
        raise LocalError(
            "No way to start the server: add a [project.scripts] entry, or a server.py that defines `mcp`."
        )
    short = project.name.lower().replace("_", "-")
    pick = next((n for n in sorted(project.scripts) if n.lower().replace("_", "-") == short), None)
    entry = project.scripts[pick or sorted(project.scripts)[0]]
    module, _, attr = entry.partition(":")
    program = (
        "import sys;from importlib import import_module as i;"
        f"sys.path[:0]=['/{ARCHIVE_ROOT}','/{ARCHIVE_ROOT}/src'];o=i({module!r});"
        f"[o:=getattr(o,a) for a in {attr!r}.split('.')];sys.exit(o())"
    )
    return ["/srv/venv/bin/python", "-c", program]


def _walk(root: Path, skipped: list[str]) -> list[tuple[str, Path, bool]]:
    entries: list[tuple[str, Path, bool]] = []
    real_root = os.path.realpath(root)
    stack = [root]
    while stack:
        directory = stack.pop()
        with os.scandir(directory) as it:
            children = sorted(it, key=lambda e: e.name)
        for child in children:
            rel = Path(child.path).relative_to(root).as_posix()
            mode = child.stat(follow_symlinks=False).st_mode
            if stat.S_ISLNK(mode):
                target = os.path.realpath(child.path)
                if os.path.commonpath([real_root, target]) != real_root:
                    raise LocalError(f"{rel} is a symlink that leaves the folder; refusing the whole run.")
                skipped.append(f"{rel} (symlink, not copied)")
            elif stat.S_ISDIR(mode):
                if is_secret_name(child.name, is_dir=True):
                    skipped.append(f"{rel}/")
                else:
                    entries.append((rel, Path(child.path), True))
                    stack.append(Path(child.path))
            elif stat.S_ISREG(mode):
                if is_secret_name(child.name):
                    skipped.append(rel)
                else:
                    entries.append((rel, Path(child.path), False))
            else:
                skipped.append(f"{rel} (not a regular file)")
    return sorted(entries)


def build_archive(folder: Path, project: LocalProject) -> LocalArchive:
    """A filtered tar of the folder under srv/app, plus the requirements list. Reads only."""
    skipped: list[str] = []
    entries = _walk(folder, skipped)
    files = [e for e in entries if not e[2]]
    if len(files) > MAX_FILES:
        raise LocalError(
            f"The folder has more than {MAX_FILES} files to copy; pass a smaller project folder."
        )
    buffer = io.BytesIO()
    total = 0
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:

        def add_dir(name: str) -> None:
            info = tarfile.TarInfo(name)
            info.type, info.mode = tarfile.DIRTYPE, 0o755
            archive.addfile(info)

        def add_file(name: str, data: bytes, mode: int) -> None:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), mode
            archive.addfile(info, io.BytesIO(data))

        add_dir("srv")
        add_dir(ARCHIVE_ROOT)
        for rel, path, is_dir in entries:
            if is_dir:
                add_dir(f"{ARCHIVE_ROOT}/{rel}")
                continue
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(fd, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode):
                    skipped.append(f"{rel} (changed while reading)")
                    continue
                total += info.st_size
                if total > MAX_BYTES:
                    raise LocalError(f"The folder is larger than {MAX_BYTES // (1024 * 1024)} MiB to copy.")
                data = handle.read(info.st_size)
            add_file(f"{ARCHIVE_ROOT}/{rel}", data, 0o755 if info.st_mode & 0o111 else 0o644)
        add_file("srv/requirements.txt", ("\n".join(project.dependencies) + "\n").encode(), 0o644)
    return LocalArchive(tar=buffer.getvalue(), files=len(files), size=total, skipped=skipped)


def tree_digest(folder: Path) -> str:
    """Hash of the whole tree: names, types, modes, sizes and times, plus contents. Reads only.

    Files with secret-looking names, and anything inside a skipped folder, are never
    opened; their size and times stand in for their contents, so a change still shows.
    """
    digest = hashlib.sha256()
    for directory, dirs, names in os.walk(folder, followlinks=False):
        dirs.sort()
        for name in sorted(names + dirs):
            path = os.path.join(directory, name)
            info = os.lstat(path)
            rel = os.path.relpath(path, folder)
            digest.update(f"{rel}\0{info.st_mode}\0{info.st_size}\0{info.st_mtime_ns}\0".encode())
            if stat.S_ISLNK(info.st_mode):
                digest.update(os.readlink(path).encode())
            elif stat.S_ISREG(info.st_mode):
                if is_secret_name(name) or any(part in _SKIP_DIRS for part in rel.split(os.sep)):
                    digest.update(f"{info.st_ctime_ns}".encode())
                    continue
                with open(path, "rb") as handle:
                    for block in iter(lambda: handle.read(1 << 20), b""):
                        digest.update(block)
    return digest.hexdigest()
