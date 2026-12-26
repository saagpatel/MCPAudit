"""`local:PATH`: copy a Python project folder for a sealed run, never mount it.

The folder is only read. Secret-looking files and folders are never opened, so they cannot
reach the image. A symlink that leaves the folder refuses the whole run. Files are opened
relative to directory handles with no-follow flags, so a link swapped in while the copy runs
cannot lead outside the folder. Nothing here executes the project: dependencies and the
start command come from its `pyproject.toml` as data.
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

from mcp_audit.trust.shown import shown

MAX_FILES = 5000
MAX_BYTES = 20 * 1024 * 1024
MAX_DIGEST_ENTRIES = 100_000
ARCHIVE_ROOT = "srv/app"

# Settings folders of agents and editors can hold keys, and no server needs them to run.
_SECRET_DIRS = frozenset(
    {
        ".aws", ".ssh", ".gnupg", ".docker", ".kube", ".git",
        ".claude", ".codex", ".cursor", ".gemini", ".vscode", ".idea",
    }
)  # fmt: skip
_NOISE_DIRS = frozenset(
    {
        "venv", "env", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
        ".tox", ".nox", ".hg", ".svn", "mcp-audit-trust", "mcp-audit-trust-diff",
    }
)  # fmt: skip
_SECRET_NAME = re.compile(
    r"""^(
      \.env.*|.+\.env(\..*)?|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.git-credentials|\.git|
      \.?mcp\.json|auth\.json|keys?\.json|kubeconfig|\.htpasswd|.*\.tfstate(\..*)?|tokens?\.(json|ya?ml|toml|txt)|
      .*\.(pem|key|p12|pfx|jks|keystore|ppk|gpg|asc|kdbx|p8)|
      id_(rsa|dsa|ecdsa|ed25519).*|
      \.?(credentials?|secrets?|client[-_]?secrets?|service[-_]?accounts?)([-_.].*)?
    )$""",
    re.IGNORECASE | re.VERBOSE,
)
# As a whole word anywhere in a name: .secrets.toml, google_token.json, gcp-oauth.keys.json.
_SECRET_WORD = re.compile(
    r"(?<![a-z])(credentials?|(client[-_]?)?secrets?|tokens?|passwords?|passwd|service[-_.]?accounts?"
    r"|(api|private|access)[-_.]?keys?|oauth.*[-_.]keys?)(?![a-z])",
    re.IGNORECASE,
)
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
# With such a word later in their name, code, texts and pictures are about secrets: token-guide.md.
_ABOUT = (
    ".py .pyi .md .rst .html .css .scss .js .mjs .cjs .ts .tsx .jsx .svg .png .jpg .j2 .jinja .jinja2 .sql"
).split()
_DIR_PREFIXES = (".venv", ".env")
_REQUIREMENT = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9._,\s-]{1,80}\])?\s*"
    r"(?:(?:~=|==|!=|<=|>=|<|>|===)\s*[A-Za-z0-9.*+!_-]{1,40}"
    r"(?:\s*,\s*(?:~=|==|!=|<=|>=|<|>|===)\s*[A-Za-z0-9.*+!_-]{1,40})*)?"
    r"(?:\s*;[^@#\n]{0,200})?$"
)
_PARENTHESES = re.compile(r"^([^();]*?)\s*\(\s*([~=!<>][^();]*)\)(?=\s*(?:;|$))")
_PLAIN_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?")
_PLAIN_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_!-]{0,60}")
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
    tar: bytes  # the filtered copy, under srv/app
    requirements_tar: bytes  # srv/requirements.txt only; sent before the copy so installs cannot read it
    files: int
    size: int
    skipped: list[str] = field(default_factory=list)


def is_secret_name(name: str, is_dir: bool = False) -> bool:
    """True for names that are never copied and never opened."""
    lower = name.lower()
    if _SECRET_NAME.match(name) and not (lower.endswith((".py", ".pyi")) and not lower.startswith(".env")):
        return True
    if is_dir and (lower in _SECRET_DIRS or lower in _NOISE_DIRS or lower.startswith(_DIR_PREFIXES)):
        return True
    if _SECRET_WORD.fullmatch(name.partition(".")[0]) and not lower.endswith((".py", ".pyi")):
        return True  # Nothing but the word: passwords.md is a list of them, token-guide.md is not.
    return _has_secret_word(name) and (is_dir or not lower.endswith(tuple(_ABOUT)))


def _has_secret_word(name: str) -> bool:
    return bool(_SECRET_WORD.search(_CAMEL.sub("_", name)))


def _is_package(name: str, dir_fd: int) -> bool:
    """Whether a folder such as secret_manager/ is Python code. What it holds is still looked at."""
    if not name.isidentifier() or not _has_secret_word(name):
        return False
    try:
        return stat.S_ISREG(os.stat(f"{name}/__init__.py", dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


def resolve_folder(raw: str) -> Path:
    folder = Path(raw).expanduser()
    try:
        resolved = folder.resolve(strict=True)
    except OSError:
        raise LocalError("The folder does not exist or cannot be looked up.") from None
    if not resolved.is_dir():
        raise LocalError("That is a file, not a folder.")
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
    if not _PLAIN_NAME.fullmatch(project["name"]):
        raise LocalError("The [project] name is not a plain project name.")
    if "dependencies" in (project.get("dynamic") or []):
        raise LocalError("Dependencies marked dynamic are not supported; list them in [project].")
    raw_deps = project.get("dependencies", [])
    if not isinstance(raw_deps, list) or not all(isinstance(d, str) for d in raw_deps):
        raise LocalError("[project] dependencies must be a list of strings.")
    dependencies: list[str] = []
    for dep in raw_deps:
        # Poetry writes the limits in parentheses: httpx (>=0.27,<0.29).
        text = _PARENTHESES.sub(r"\1\2", dep.strip())
        # A line break of any kind would start a new line, which could be an option.
        if (
            not text.isprintable()
            or "@" in text.split(";", 1)[0]
            or text.startswith("-")
            or not _REQUIREMENT.fullmatch(text)
        ):
            raise LocalError(
                f"Dependency {shown(dep)!r} is not a plain name with version limits; not installing."
            )
        dependencies.append(text)
    _refuse_other_sources(data, dependencies)
    raw_scripts = project.get("scripts", {})
    scripts = {
        str(k): str(v)
        for k, v in (raw_scripts.items() if isinstance(raw_scripts, dict) else [])
        if _ENTRY.fullmatch(str(v))
    }
    version = project.get("version")
    description = project.get("description")
    server = folder / "server.py"
    return LocalProject(
        name=project["name"],
        version=version if isinstance(version, str) and _PLAIN_VERSION.fullmatch(version) else None,
        dependencies=dependencies,
        scripts=scripts,
        description=description if isinstance(description, str) else None,
        server_py=server.is_file() and not server.is_symlink(),
    )


def _refuse_other_sources(data: dict[str, object], dependencies: list[str]) -> None:
    """pip would fetch a package of the same name from PyPI: other code than the project uses."""
    tool = data.get("tool")
    tool = tool if isinstance(tool, dict) else {}
    for name in ("poetry", "pdm"):
        if isinstance(table := tool.get(name), dict) and table.get("source"):
            raise LocalError(
                f"[tool.{name}] names another package source. This check installs from PyPI only, so it "
                "would look at other code; not installing."
            )
    uv = tool.get("uv")
    if not isinstance(uv, dict):
        return
    raw = uv.get("sources")
    sources = {_canonical(str(name)) for name in raw} if isinstance(raw, dict) else set()
    taken = sources & {_canonical(re.split(r"[^A-Za-z0-9._-]", dep, maxsplit=1)[0]) for dep in dependencies}
    if taken or any(uv.get(key) for key in ("index", "index-url", "extra-index-url", "find-links")):
        raise LocalError(
            "[tool.uv] takes dependencies from another source or index. This check installs from PyPI "
            "only, so it would look at other code; not installing."
        )


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def start_command(project: LocalProject) -> list[str]:
    """The command that starts the project inside the run image."""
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
    # Named like the project, else by what it starts, so that a script such as "dev" comes last.
    pick = min(
        project.scripts,
        key=lambda n: (
            n.lower().replace("_", "-") != short,
            "mcp" not in n.lower(),
            "server" not in n.lower(),
            n,
        ),
    )
    entry = project.scripts[pick]
    module, _, attr = entry.partition(":")
    program = (
        "import sys;from importlib import import_module as i;"
        f"sys.path[:0]=['/{ARCHIVE_ROOT}','/{ARCHIVE_ROOT}/src'];o=i({module!r});"
        f"[o:=getattr(o,a) for a in {attr!r}.split('.')];sys.exit(o())"
    )
    return ["/srv/venv/bin/python", "-c", program]


@dataclass
class _Walk:
    root_real: str
    dirs: list[str] = field(default_factory=list)
    files: list[tuple[str, bytes, int]] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    size: int = 0


_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_FILE_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)


def _inside(root_real: str, target: str) -> bool:
    return target == root_real or target.startswith(root_real + os.sep)


def _scan(dir_fd: int, rel: str, real_dir: str, walk: _Walk, code_only: bool = False) -> None:
    with os.scandir(dir_fd) as it:
        children = sorted(it, key=lambda e: e.name)
    for entry in children:
        name = entry.name
        path = f"{rel}{name}"
        mode = entry.stat(follow_symlinks=False).st_mode
        if stat.S_ISLNK(mode):
            link = os.readlink(name, dir_fd=dir_fd)
            if not _inside(walk.root_real, os.path.realpath(os.path.join(real_dir, link))):
                raise LocalError(
                    f"{shown(path)} is a symlink that leaves the folder; refusing the whole run."
                )
            walk.skipped.append(f"{path} (symlink, not copied)")
        elif stat.S_ISDIR(mode):
            if is_secret_name(name, is_dir=True) and not _is_package(name, dir_fd):
                walk.skipped.append(f"{path}/")
                continue
            child = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
            try:
                try:
                    os.stat("pyvenv.cfg", dir_fd=child, follow_symlinks=False)
                    walk.skipped.append(f"{path}/ (virtual environment)")
                    continue
                except FileNotFoundError:
                    pass
                walk.dirs.append(path)
                # A package that is called just "secrets" can keep some beside its code.
                only = code_only or _SECRET_WORD.fullmatch(name) is not None
                _scan(child, f"{path}/", os.path.join(real_dir, name), walk, only)
            finally:
                os.close(child)
        elif stat.S_ISREG(mode):
            if is_secret_name(name) or (code_only and not name.endswith((".py", ".pyi"))):
                walk.skipped.append(path)
                continue
            if len(walk.files) >= MAX_FILES:
                raise LocalError(f"The folder has more than {MAX_FILES} files to copy; use a smaller folder.")
            fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
            with os.fdopen(fd, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode):
                    walk.skipped.append(f"{path} (changed while reading)")
                    continue
                walk.size += info.st_size
                if walk.size > MAX_BYTES:
                    raise LocalError(f"The folder is larger than {MAX_BYTES // (1024 * 1024)} MiB to copy.")
                data = handle.read(info.st_size)
            walk.files.append((path, data, 0o755 if info.st_mode & 0o111 else 0o644))
        else:
            walk.skipped.append(f"{path} (not a regular file)")


def _tar(members: list[tuple[str, bytes | None, int]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, data, mode in members:
            info = tarfile.TarInfo(name)
            info.mode = mode
            if data is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def build_archive(folder: Path, project: LocalProject) -> LocalArchive:
    """A filtered tar of the folder under srv/app, plus the requirements list. Reads only."""
    walk = _Walk(root_real=os.path.realpath(folder))
    try:
        root_fd = os.open(folder, _DIR_FLAGS)
    except OSError:
        raise LocalError("The folder could not be opened.") from None
    try:
        _scan(root_fd, "", walk.root_real, walk)
    except LocalError:
        raise
    except OSError as exc:
        raise LocalError(f"A file could not be read while copying ({type(exc).__name__}).") from None
    finally:
        os.close(root_fd)
    members: list[tuple[str, bytes | None, int]] = [("srv", None, 0o755), (ARCHIVE_ROOT, None, 0o755)]
    members += [(f"{ARCHIVE_ROOT}/{d}", None, 0o755) for d in walk.dirs]
    members += [(f"{ARCHIVE_ROOT}/{n}", data, mode) for n, data, mode in walk.files]
    requirements = ("\n".join(project.dependencies) + "\n").encode()
    return LocalArchive(
        tar=_tar(members),
        requirements_tar=_tar([("srv", None, 0o755), ("srv/requirements.txt", requirements, 0o644)]),
        files=len(walk.files),
        size=walk.size,
        skipped=walk.skipped,
    )


def tree_digest(folder: Path) -> str:
    """Hash of the whole tree: names, types, modes, sizes and times, plus contents. Reads only.

    Files with secret-looking names, and anything inside a skipped folder, are never
    opened; their size and times stand in for their contents, so a change still shows.
    """

    def unreadable(error: OSError) -> None:
        raise error

    digest = hashlib.sha256()
    seen = 0
    for directory, dirs, names in os.walk(folder, onerror=unreadable, followlinks=False):
        dirs.sort()
        for name in sorted(names + dirs):
            seen += 1
            if seen > MAX_DIGEST_ENTRIES:
                raise LocalError("The folder has too many entries to check; use a smaller project folder.")
            path = os.path.join(directory, name)
            info = os.lstat(path)
            rel = os.path.relpath(path, folder)
            digest.update(f"{rel}\0{info.st_mode}\0{info.st_size}\0{info.st_mtime_ns}\0".encode())
            if stat.S_ISLNK(info.st_mode):
                digest.update(os.readlink(path).encode())
            elif stat.S_ISREG(info.st_mode):
                parts = rel.split(os.sep)
                hidden = is_secret_name(name) or any(is_secret_name(p, is_dir=True) for p in parts[:-1])
                if hidden:
                    digest.update(f"{info.st_ctime_ns}".encode())
                    continue
                with open(path, "rb") as handle:
                    for block in iter(lambda: handle.read(1 << 20), b""):
                        digest.update(block)
    return digest.hexdigest()
