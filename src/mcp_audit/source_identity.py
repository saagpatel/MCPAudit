"""Decide when two sightings of an MCP server are the same server.

One server shows up under different names and command shapes: ``personal-ops``
in one client, ``personal_ops`` in another, and a bare ``node .../mcp-server.js``
in the process table. Each sighting gets a stable key from its redacted launch
(a package, module, script or URL host and path) and a normalized name; sightings
that share either one are one server. ``a-b`` and ``a_b`` are one name.
"""

from __future__ import annotations

import os

# Tools that run a package: the identity is the package, not the runner.
PACKAGE_RUNNERS = {"npx", "bunx", "uvx", "pnpm", "yarn", "dlx"}
# Interpreters and launchers: the identity is the module (-m) or the script.
LAUNCHERS = {"python", "python3", "uv", "uvx", "poetry", "pipx", "node", "bun", "deno"}
# Shell shims to see through to the real first argument.
SHIMS = {"sh", "bash", "zsh", "env", "exec"}
# A script is identified by its path, not its bare basename: two different
# project-local `server.js` files are two servers.
SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".py", ".rb", ".php", ".pl", ".sh")
_RELAX_SUFFIXES = ("-mcp-server", "-mcp-srv", "-mcp", "-server")


def normalize_name(name: str) -> str:
    """Fold name variants together: 'personal_ops' and 'Personal-Ops' become 'personal-ops'."""
    return name.strip().lower().replace("_", "-").replace(" ", "-")


def relaxed_name(name: str) -> str:
    """Strip trailing -mcp or -server decorations so a process matches its configured twin."""
    n = normalize_name(name)
    changed = True
    while changed:
        changed = False
        for suffix in _RELAX_SUFFIXES:
            if n.endswith(suffix) and len(n) > len(suffix):
                n = n[: -len(suffix)]
                changed = True
    return n


def normalize_url(url: str) -> str:
    """Host and path only: no scheme, no userinfo, no query, no fragment."""
    u = url.strip().lower()
    for scheme in ("https://", "http://", "sse://", "ws://", "wss://"):
        if u.startswith(scheme):
            u = u[len(scheme) :]
            break
    u = u.split("#", 1)[0].split("?", 1)[0]
    host, slash, rest = u.partition("/")
    return (host.rpartition("@")[2] + slash + rest).rstrip("/")


def _strip_version(pkg: str) -> str:
    if pkg.startswith("@"):
        at = pkg.find("@", 1)
        return pkg[:at] if at != -1 else pkg
    return pkg.split("@", 1)[0]


def _script_token(path: str) -> str:
    p = path.strip().lower()
    base = os.path.basename(p)
    if base.endswith(SCRIPT_EXTS):
        parent = os.path.basename(os.path.dirname(p))
        if parent and parent != ".":
            return f"{parent}/{base}"
    return base


def _first_non_flag(args: list[str]) -> str | None:
    return next((a for a in args if a and not a.startswith("-")), None)


def _first_package(args: list[str]) -> str | None:
    skip = {"exec", "dlx", "run", "tool"}
    for a in args:
        if a and not a.startswith("-") and a not in skip:
            return _strip_version(a)
    return None


def _module_after_m(args: list[str]) -> str | None:
    for i, a in enumerate(args):
        if a == "-m" and i + 1 < len(args):
            return args[i + 1]
    return None


def stdio_reference(command: str | None, args: list[str]) -> str:
    """Reduce a command and its arguments to a stable identity token."""
    cmd = (command or "").strip()
    base = os.path.basename(cmd).lower()
    args = list(args)
    ref = cmd
    if base in SHIMS:
        nxt = _first_non_flag([a for a in args if "=" not in a])
        if nxt:
            base = os.path.basename(nxt).lower()
            args = args[args.index(nxt) + 1 :] if nxt in args else args
            ref = nxt
    if base in PACKAGE_RUNNERS:
        pkg = _first_package(args)
        if pkg:
            return os.path.basename(pkg).lower() if "/" in pkg and not pkg.startswith("@") else pkg.lower()
    if base in LAUNCHERS:
        module = _module_after_m(args)
        if module:
            return module.lower()
        script = _first_non_flag([a for a in args if a not in PACKAGE_RUNNERS])
        if script:
            return _script_token(script)
    if base:
        return _script_token(ref)
    script = _first_non_flag(args)
    return _script_token(script) if script else "unknown"


def signature(command: str | None, args: list[str], url: str | None) -> str:
    """A stable cross-source key for one server. Pass redacted values only."""
    if url:
        return "url:" + normalize_url(url)
    return "cmd:" + stdio_reference(command, args)
