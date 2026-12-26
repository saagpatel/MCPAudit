"""Throwaway container sandbox: install a package, run it, record writes and egress attempts.

Two containers share one network namespace. The sinkhole container owns it:
no real network, a dummy default route, and iptables redirects that send every
DNS query and TCP connection to local recorders (see sinkhole_agent.py). The
server container joins that namespace as an unprivileged user with all
capabilities dropped and no host mounts; its home is a scratch directory
inside the container. File writes come from `docker diff` against the
installed image, so they include everything outside tmpfs mounts.
"""

from __future__ import annotations

import io
import json
import os
import posixpath
import re
import secrets
import shutil
import subprocess
import tarfile
from collections.abc import Callable, Iterable, Sequence
from contextlib import suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from subprocess import DEVNULL
from typing import Any

import anyio
from mcp.client.stdio import StdioServerParameters

from mcp_audit.trust.models import FileChange, NetworkEvent, PackageRef, Phase
from mcp_audit.trust.shown import shown

DEFAULT_NODE_IMAGE = "node:24-slim"
DEFAULT_PYTHON_IMAGE = "python:3.13-slim"
DEFAULT_SINK_BASE_IMAGE = "python:3.13-alpine"
LABEL = "io.mcp-audit.trust=1"
RUN_LABEL = "io.mcp-audit.trust.run"
SERVER_USER = "10001:10001"
HOME = "/scratch"
# Where a write in the home is only a note, unless the place itself is a link.
HARMLESS = (".cache", ".npm/_cacache", ".npm/_logs", "tmp", ".tmp", "temp")
STAT_BATCH = 500
MAX_STAT_PATHS = 20000
MAX_CHANGES = 20000  # Per phase. Beyond it, recording is unconfirmed.
ATTEST_SECONDS = 20.0
_NO_WRITES = "The file writes could not be read"
MAX_TAR_START = 16 * 1024
_PASSTHROUGH_ENV = (
    "PATH",
    "HOME",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
)

_NPM_META = (
    'const p=require("/srv/node_modules/"+process.argv[1]+"/package.json");'
    'console.log("MCPAUDIT_META="+JSON.stringify({version:p.version||null,bin:p.bin||null}))'
)
# Read the installed distribution with the base interpreter in isolated mode with
# `site` disabled. Starting the venv interpreter would run any `.pth` hook a wheel
# shipped, as root with real network, before observation starts.
_PYPI_META = (
    "import glob,importlib.metadata as m,json,sys;"
    "p=glob.glob('/srv/venv/lib/python*/site-packages');"
    "d=next(iter(m.distributions(name=sys.argv[1],path=p)));"
    "s=sorted(e.name for e in d.entry_points if e.group=='console_scripts');"
    "print('MCPAUDIT_META='+json.dumps({'version':d.version,'scripts':s}))"
)
_NPM_INSTALL = r"""set -eu
mkdir -p /srv /scratch
cd /srv
printf '{"name":"mcp-audit-trust-install","private":true}' > package.json
npm install --no-audit --no-fund --no-update-notifier --loglevel=error \
  $3 --save-exact "$1" >&2
chown -R 10001:10001 /scratch
chmod -R a+rX /srv
node -e "$4" "$2"
"""
# Only the dependency list is in the container while this runs, at /srv/requirements.txt.
# The project copy goes in afterwards; the project itself is never built or installed.
_LOCAL_INSTALL = r"""set -eu
mkdir -p /scratch
python -m venv /srv/venv
/srv/venv/bin/pip install --disable-pip-version-check --no-input --quiet \
  $1 -r /srv/requirements.txt >&2
chown -R 10001:10001 /scratch
chmod -R a+rX /srv
"""
_PYPI_INSTALL = r"""set -eu
mkdir -p /scratch
python -m venv /srv/venv
/srv/venv/bin/pip install --disable-pip-version-check --no-input --quiet \
  $3 "$1" >&2
chown -R 10001:10001 /scratch
chmod -R a+rX /srv
python -I -S -c "$4" "$2"
"""


# The runtime client copies the proxies of its own config.json, user name and password
# included, into every container and build that does not set these variables itself.
PROXY_NAMES = tuple(
    name
    for upper in ("HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY", "NO_PROXY")
    for name in (upper, upper.lower())
)
_NO_PROXY_ENV = tuple(arg for name in PROXY_NAMES for arg in ("--env", f"{name}="))
_NO_PROXY_BUILD_ARGS = tuple(arg for name in PROXY_NAMES for arg in ("--build-arg", f"{name}="))
_NO_LOG = ("--log-driver", "none")  # It could keep what a tool returned.


class RuntimeUnavailable(RuntimeError):
    """No reachable container runtime; nothing was started."""


class SandboxError(RuntimeError):
    """The sandbox could not be prepared. The text is our own: it never repeats the client's output."""


@dataclass(frozen=True)
class SandboxConfig:
    binary: str = "docker"
    node_image: str = DEFAULT_NODE_IMAGE
    python_image: str = DEFAULT_PYTHON_IMAGE
    sink_base_image: str = DEFAULT_SINK_BASE_IMAGE
    allow_install_scripts: bool = False
    install_timeout: float = 600.0
    memory: int = 1 << 30
    cpus: int = 1
    pids_limit: int = 256


@dataclass
class Prepared:
    image: str
    base_image: str
    base_digest: str | None
    command: list[str]
    version: str | None
    notes: list[str] = field(default_factory=list)


@dataclass
class _Seen:
    changes: dict[str, str] = field(default_factory=dict)
    stats: dict[str, str] = field(default_factory=dict)
    last_seq: int = 0
    opened: dict[int, NetworkEvent | None] = field(default_factory=dict)


@dataclass
class PhaseRecord:
    """What one snapshot found since the previous one."""

    changes: list[FileChange]
    truncated: int
    network: list[NetworkEvent]
    rewrites_checked: bool
    gaps: list[str] = field(default_factory=list)

    def fill(self, phase: Phase) -> None:
        phase.file_changes, phase.file_changes_truncated = self.changes, self.truncated
        phase.network, phase.rewrites_checked, phase.gaps = self.network, self.rewrites_checked, self.gaps


class Unrecorded(SandboxError):
    """The writes or the network could not be read, so the session has to end. The rest is in `record`."""

    def __init__(self, record: PhaseRecord) -> None:
        super().__init__(" ".join(record.gaps))
        self.record = record


def parse_stat(output: str) -> dict[str, str]:
    """Parse `stat --printf '%F\\t%s\\t%y\\t%n\\n'` into path -> 'type|size mtime'."""
    stats: dict[str, str] = {}
    for line in output.splitlines():
        parts = line.split("\t", 3)
        if len(parts) == 4 and parts[3].startswith("/"):
            stats[parts[3]] = f"{parts[0]}|{parts[1]} {parts[2]}"
    return stats


_RUNTIME_LINE = re.compile(r"v?(\d+(?:\.\d+){0,3})\S* ([a-z]+)/\S+")
_VOLUME = re.compile(r"[0-9a-f]{64}")
_STATE = re.compile(r"([a-z]+) (\d+)\s*")
_DIGEST = re.compile(r"@(sha256:[0-9a-f]{64})")
_ID = re.compile(r"(?:sha256:)?[0-9a-f]{64}")
# What `attest` asks the runtime for, and what this command had asked for.
_ISOLATION = {
    "Host mounts": ("{{json .Mounts}}", {"[]", "null"}, "none"),
    "Capabilities": (
        "{{json .HostConfig.CapDrop}}{{json .HostConfig.CapAdd}}",
        {'["ALL"]null', '["ALL"][]'},
        "all dropped, none added",
    ),
    "Network": ("{{.HostConfig.NetworkMode}}", None, "namespace of the sinkhole (no route out)"),
    "Limits": (
        "{{json .HostConfig.Memory}} {{json .HostConfig.NanoCpus}} {{json .HostConfig.PidsLimit}}",
        None,
        "memory, CPU and processes as asked for",
    ),
    "Privileged": ("{{json .HostConfig.Privileged}}", {"false"}, "no"),
    "Runtime log": ("{{.HostConfig.LogConfig.Type}}", {"none"}, "none"),
    "User": ("{{.Config.User}}", {SERVER_USER}, SERVER_USER),
    "Security options": ("{{json .HostConfig.SecurityOpt}}", {'["no-new-privileges"]'}, "no-new-privileges"),
}


def runtime_env() -> dict[str, str]:
    return {key: os.environ[key] for key in _PASSTHROUGH_ENV if key in os.environ}


def _folders_of(paths: Iterable[str]) -> set[str]:
    """Every folder above these paths."""
    found = {"/"}
    for path in paths:
        while (path := path.rpartition("/")[0]) and path not in found:
            found.add(path)
    return found


def parse_diff(output: str) -> list[FileChange]:
    """Parse `docker diff`, dropping directories that only changed because a child did."""
    kinds = {"A": "added", "C": "changed", "D": "deleted"}
    entries: list[tuple[str, str]] = []
    for line in output.splitlines():
        code, _, path = line.partition(" ")
        if code in kinds and path.startswith("/"):
            entries.append((posixpath.normpath(path), kinds[code]))
    folders = _folders_of(path for path, _ in entries)
    result: list[FileChange] = []
    for path, change in entries:
        if change == "changed" and path in folders:
            continue
        result.append(
            FileChange(
                path=path,
                change=change,  # type: ignore[arg-type]
                in_home=path == HOME or path.startswith(HOME + "/"),
            )
        )
    return sorted(result, key=lambda c: c.path)


def diff_paths(output: str) -> set[str]:
    """Every path `docker diff` lists, including parents parse_diff folds away."""
    return {
        posixpath.normpath(line[2:])
        for line in output.splitlines()
        if line[:2] in {"A ", "C ", "D "} and line[2:3] == "/"
    }


def _record(line: str) -> dict[str, Any] | None:
    """One line of the recorder, or None if it can't be read or has no whole number."""
    try:
        record = json.loads(line)
    except (ValueError, RecursionError):
        return None
    return record if isinstance(record, dict) and _is(record.get("seq"), int) else None


def _before_hole(output: str, after: int) -> tuple[str, bool]:
    """The lines 1 to n, and whether these are all lines and include all that were read before."""
    lines = output.splitlines()
    good = 0
    while good < len(lines) and (record := _record(lines[good])) and record["seq"] == good + 1:
        good += 1
    return "\n".join(lines[:good]), after <= good == len(lines)


def parse_sink_log(
    output: str, after: int, opened: dict[int, NetworkEvent | None] | None = None
) -> tuple[list[NetworkEvent], int, dict[str, object] | None]:
    """Return the events after line `after`, the highest line seen, and the ready/setup record.

    With the same `opened` in each call, a name that arrives late completes its earlier event, and
    a connection that is already known is no new one. sink_log_gap reports what is left out here.
    """
    events: list[NetworkEvent] = []
    # None once nothing can be added: its details came, or it was opened again.
    opened = {} if opened is None else opened
    last = after
    status: dict[str, object] | None = None
    for line in output.splitlines():
        if (record := _record(line)) is None:
            continue
        seq, kind, conn = record["seq"], str(record.get("kind")), record.get("conn")
        if kind in {"ready", "setup_error"}:
            status = record
        if seq <= after:
            continue
        last = max(last, seq)
        if kind == "tcp_detail":
            # SNI and Host arrive after the connect record, which keeps its phase.
            if isinstance(conn, int) and (event := opened.get(conn)) is not None:
                opened[conn] = None
                event.sni = _host(record.get("sni"))
                event.http_method = _text(record.get("http_method"))
                event.http_host = _host(record.get("http_host"))
        if kind == "tcp" and isinstance(conn, int) and conn in opened:
            opened[conn] = None
            continue
        if kind not in {"dns", "tcp", "udp"}:
            continue
        events.append(
            NetworkEvent(
                kind=kind,  # type: ignore[arg-type]
                host=_host(record.get("name")),
                ip=_host(record.get("dst_ip")),
                port=record.get("dst_port") if isinstance(record.get("dst_port"), int) else None,
                sni=_host(record.get("sni")),
                http_method=_text(record.get("http_method")),
                http_host=_host(record.get("http_host")),
                qtype=record.get("qtype") if isinstance(record.get("qtype"), int) else None,
            )
        )
        if kind == "tcp" and isinstance(conn, int):
            opened[conn] = events[-1]
    return events, last, status


# The recorder's own records: the fields each has to have, and those it can have.
_RECORDS: dict[str, tuple[dict[str, type], dict[str, type]]] = {
    "ready": ({"ipv6": bool}, {}),
    "dns": ({"name": str, "qtype": int}, {}),
    "tcp": ({"conn": int, "dst_ip": str, "dst_port": int}, {"name": str}),
    "tcp_detail": ({"conn": int, "bytes": int}, {"sni": str, "http_method": str, "http_host": str}),
    "udp": ({"bytes": int}, {}),
}


def _is(value: object, wanted: type | None) -> bool:
    return type(value) is wanted and (not isinstance(value, int) or value >= 0)


def _understood(record: dict[str, object]) -> bool:
    kind = record.get("kind")
    if not isinstance(kind, str) or kind not in _RECORDS:
        return False
    needed, possible = _RECORDS[kind]
    given = {key: value for key, value in record.items() if key not in {"kind", "seq", "t"}}
    # A request without a Host header has null there.
    return needed.keys() <= given.keys() and all(
        _is(value, (needed | possible).get(key)) or (key == "http_host" and value is None)
        for key, value in given.items()
    )


def sink_log_gap(output: str) -> str:
    """What keeps the recorder's whole log from being complete, or "": lines 1 to n and an end that says n."""
    record: dict[str, Any] = {}
    reasons: dict[str, None] = {}
    opened: set[int] = set()
    waiting: set[int] = set()  # Those without their details yet.
    for number, line in enumerate(output.splitlines(), start=1):
        record = _record(line) or {}
        kind = record.get("kind")
        if not record:
            reasons["has an unreadable line"] = None
        elif record["seq"] != number:
            reasons["misses a line"] = None
        if kind == "limit":
            reasons["reached its limit, so later attempts are not in it"] = None
        elif kind == "lost":
            reasons["lost an attempt that it could not handle"] = None
        elif record and kind != "end" and not _understood(record):
            reasons["has a line that is not understood"] = None
        elif kind in {"tcp", "tcp_detail"} and not reasons:  # After a hole this would only follow from it.
            # A connection is opened once and has at most one line with details after that.
            conn = record["conn"]
            if conn in opened if kind == "tcp" else conn not in waiting:
                reasons["has details without their attempt, or a connection twice"] = None
            opened.add(conn)
            waiting ^= {conn}
    lost = record.get("dropped")
    needed = {"InErrors", "ListenOverflows", "ListenDrops"}
    if record.get("kind") != "end" or record.get("count") != record["seq"]:
        reasons["has no proper end"] = None
    elif record.get("waiting") is not False:
        reasons["ended while attempts were still waiting to be recorded"] = None
    elif (
        not isinstance(lost, dict)
        or not needed <= lost.keys() <= needed | {"Udp6InErrors"}
        or not all(_is(value, int) for value in lost.values())
    ):
        reasons["can miss attempts: the system's count of what it dropped could not be read"] = None
    elif any(lost.values()):
        # An overflow is counted as a drop, too.
        tcp = max(lost["ListenOverflows"], lost["ListenDrops"])
        udp = lost["InErrors"] + lost.get("Udp6InErrors", 0)
        text = f"misses what the system dropped before the recorder saw it: {tcp} TCP and {udp} UDP packets"
        reasons[text] = None
    if waiting and not reasons:  # The recorder writes the details of every connection before its end.
        reasons["has an attempt without its details"] = None
    return "; it ".join(reasons)


def _text(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    # A name and its port, or a marker, never a part: see the agent.
    return value if len(value) <= 259 else "overlong-name"


_NOT_HOSTNAME = re.compile(r"[^a-z0-9._:-]")


def _host(value: object) -> str | None:
    """Server-controlled names reduced to a hostname alphabet, so they cannot carry
    line breaks or markup into suggestion lines; anything else becomes '?'."""
    text = _text(value)
    # First shown, then reduced: without its "=" a label would no longer mark a credential.
    return _NOT_HOSTNAME.sub("?", shown(text).lower()) if text else None


def choose_command(package: PackageRef, meta: dict[str, object]) -> list[str]:
    """Pick the executable an installed package exposes, preferring one named like the package."""
    short = package.identifier.rsplit("/", 1)[-1]
    if package.registry_type == "npm":
        bin_field = meta.get("bin")
        if isinstance(bin_field, str) and bin_field:
            return [f"/srv/node_modules/.bin/{short}"]
        if isinstance(bin_field, dict) and bin_field:
            names = sorted(str(k) for k in bin_field)
            return [f"/srv/node_modules/.bin/{short if short in names else names[0]}"]
        raise SandboxError(f"npm package {package.identifier} declares no executable (bin).")
    scripts = meta.get("scripts")
    names = sorted(str(s) for s in scripts) if isinstance(scripts, list) else []
    if not names:
        raise SandboxError(f"PyPI project {package.identifier} declares no console script.")
    normal = short.lower().replace("_", "-")
    pick = next((n for n in names if n.lower().replace("_", "-") == normal), names[0])
    return [f"/srv/venv/bin/{pick}"]


def sink_context(agent_source: bytes, base_image: str) -> bytes:
    """Build an in-memory docker build context for the sinkhole image."""
    dockerfile = (
        f"FROM {base_image}\n"
        "RUN apk add --no-cache iptables ip6tables iproute2\n"
        "COPY sinkhole_agent.py /sinkhole_agent.py\n"
        'ENTRYPOINT ["python3", "-u", "/sinkhole_agent.py"]\n'
    ).encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data in (("Dockerfile", dockerfile), ("sinkhole_agent.py", agent_source)):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class Sandbox:
    """One run's containers. Use as an async context manager; exit removes everything it made."""

    def __init__(self, config: SandboxConfig, cleaned_up: Callable[[str], None] = lambda _: None) -> None:
        self.config = config
        self.cleaned_up = cleaned_up  # Called with "" or with what can be left.
        self.name = Path(config.binary).name
        resolved = shutil.which(config.binary)
        if resolved is None:
            raise RuntimeUnavailable(f"{self.name} is not installed or not on PATH.")
        self.binary = resolved
        # Attestations would give the recorder's image a new id in every build.
        self.env = runtime_env() | {"BUILDX_NO_DEFAULT_ATTESTATIONS": "1"}
        run_id = secrets.token_hex(4)
        self.sink = f"mcp-audit-trust-sink-{run_id}"
        self.server = f"mcp-audit-trust-server-{run_id}"
        self.installer = f"mcp-audit-trust-install-{run_id}"
        # Only what carries this label is ever removed: a name could belong to someone else.
        self.label = f"{RUN_LABEL}={secrets.token_hex(16)}"
        self.labels = ("--label", LABEL, "--label", self.label)
        self.sink_id = self.server_id = ""  # As the runtime returned them.
        self.install_ran = False
        self.stopped_early = False  # Because the server's isolation was not confirmed.
        self.runtime: str | None = None
        self.ipv6 = False
        self._seen = _Seen()
        self._started = False  # Whether there can be anything to remove.

    async def docker(
        self, *args: str, input: bytes | None = None, timeout: float = 60.0, check: bool = True
    ) -> subprocess.CompletedProcess[bytes]:
        try:
            with anyio.fail_after(timeout):
                result = await anyio.run_process([self.binary, *args], input=input, check=False, env=self.env)
        except TimeoutError:
            raise SandboxError(f"{self.name} {args[0]} timed out after {timeout:.0f}s.") from None
        except (OSError, ExceptionGroup) as exc:  # A group: it ended before it had read its input.
            raise SandboxError(f"{self.name} {args[0]} could not be run ({type(exc).__name__}).") from None
        if check and result.returncode != 0:
            raise SandboxError(f"{self.name} {args[0]} failed (exit code {result.returncode}).")
        return result

    async def __aenter__(self) -> Sandbox:
        try:
            result = await self.docker(
                "version", "--format", "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}", timeout=20
            )
        except SandboxError as exc:
            raise RuntimeUnavailable(
                f"The {self.name} daemon is not reachable. Start a container runtime "
                "(Docker Desktop, colima, OrbStack) or set DOCKER_CONTEXT."
            ) from exc
        # Only the line asked for is used: a wrapper could print anything else around it.
        lines = result.stdout.decode("utf-8", "replace").splitlines()
        found = next(filter(None, map(_RUNTIME_LINE.fullmatch, lines)), None)
        if found is None or found[2] != "linux":
            raise RuntimeUnavailable("Linux containers are required; the runtime does not report them.")
        self.runtime = f"{self.name} {found[1]} (linux)"
        return self

    async def __aexit__(self, *exc: object) -> None:
        left: list[str] = []
        with anyio.CancelScope(shield=True):
            if self._started:
                # An image can declare volumes; each container then gets new ones, without our label.
                volumes = await self._volumes("ps", "--all", "--no-trunc", "--filter", f"label={self.label}")
                left += await self._remove("container", ("ps", "--all"), ("rm", "-f", "-v"))
                # Without --no-prune an image that ours was made from could go, too.
                left += await self._remove("image", ("images", "--all"), ("rmi", "-f", "--no-prune"))
                there = await self._volumes("volume", "ls") if volumes else set()
                if volumes is None or there is None:
                    left.append("volumes of these containers")
                else:
                    left += [f"volume {volume}" for volume in sorted(volumes & there)]
        text = f"Cleaning up failed, so these can be left: {', '.join(left)}. "
        self.cleaned_up(f"{text}All but volumes carry the label {self.label}." if left else "")

    async def _volumes(self, *listing: str) -> set[str] | None:
        """The volumes a listing names, or None without a usable answer."""
        column = "{{.Mounts}}" if listing[0] == "ps" else "{{.Name}}"
        try:
            result = await self.docker(*listing, "--format", column)
        except SandboxError:
            return None
        found = set(re.split(r"[,\s]+", result.stdout.decode("utf-8", "replace"))) - {""}
        # Ours have only names that the runtime makes up; anything else is not shown.
        odd = listing[0] == "ps" and not all(map(_VOLUME.fullmatch, found))
        return None if odd else found

    async def _ids(self, *listing: str) -> list[str] | None:
        """The ids of what this run made, or None without a usable answer."""
        try:
            result = await self.docker(*listing, "--filter", f"label={self.label}", "--quiet", "--no-trunc")
        except SandboxError:
            return None
        found = list(dict.fromkeys(result.stdout.decode("utf-8", "replace").split()))
        return found if all(map(_ID.fullmatch, found)) else None

    async def _remove(self, kind: str, listing: tuple[str, ...], command: tuple[str, ...]) -> list[str]:
        """Remove what this run made, by id; returns what is still listed afterwards."""
        for found in await self._ids(*listing) or []:
            with suppress(SandboxError):  # The next listing shows whether it worked.
                await self.docker(*command, found)
        left = await self._ids(*listing)
        if left is None:
            return [f"any {kind} of this run"]
        return [f"{kind} {found.removeprefix('sha256:')[:12]}" for found in left]

    def _refused(self, result: subprocess.CompletedProcess[bytes], name: str, code: int = 125) -> None:
        """Say so if a name was taken. The client's sentence is only looked for, not shown."""
        if result.returncode == code and b"is already in use by container" in result.stderr:
            raise SandboxError(f"There already is a container {name}, not of this run. It was left alone.")

    async def _not_started(self, base: str, code: int) -> SandboxError:
        found = await self.docker("image", "inspect", base, check=False)
        return SandboxError(
            f"The install container could not be started (exit code {code})."
            if found.returncode == 0
            else f"The base image {base} was not found and could not be pulled; nothing was installed."
        )

    def _installer_flags(self) -> list[str]:
        return [
            "--name",
            self.installer,
            *self.labels,
            *_NO_LOG,
            "--cap-drop",
            "ALL",
            "--cap-add",
            "CHOWN",
            "--cap-add",
            "FOWNER",
            "--cap-add",
            "DAC_OVERRIDE",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "512",
            "--memory",
            "2g",
            "--cpus",
            "2",
            *_NO_PROXY_ENV,
        ]

    async def prepare(self, package: PackageRef) -> Prepared:
        """Install the package into a fresh container and commit it as the run image."""
        from mcp_audit.trust.resolve import TargetError, is_exact_version, validate_package

        if package.registry_type == "local":
            return await self._prepare_local(package)
        try:
            validate_package(package)
        except TargetError as exc:
            raise SandboxError(str(exc)) from None
        if package.registry_type == "npm":
            base, script, meta_program = self.config.node_image, _NPM_INSTALL, _NPM_META
            spec = f"{package.identifier}@{package.version}" if package.version else package.identifier
            blocker = "" if self.config.allow_install_scripts else "--ignore-scripts"
        elif package.registry_type == "pypi":
            base, script, meta_program = self.config.python_image, _PYPI_INSTALL, _PYPI_META
            spec = f"{package.identifier}=={package.version}" if package.version else package.identifier
            blocker = "" if self.config.allow_install_scripts else "--only-binary=:all:"
        else:
            raise SandboxError(f"{package.registry_type} packages are not supported in this milestone.")
        self._started = True
        result = await self.docker(
            "run",
            *self._installer_flags(),
            # Inputs travel as positional arguments, not environment variables:
            # docker commit would carry env into the run image, telling the
            # server under review that it is being audited.
            "--entrypoint",
            "sh",
            base,
            "-c",
            script,
            "mcp-audit-install",
            spec,
            package.identifier,
            blocker,
            meta_program,
            timeout=self.config.install_timeout,
            check=False,
        )
        self._refused(result, self.installer)
        if result.returncode == 125:  # The client's own code: the container did not start.
            raise await self._not_started(base, 125)
        self.install_ran = True
        if result.returncode != 0:
            # pip's sentence is only looked for, not shown. npm skips blocked scripts without failing.
            no_wheel = package.registry_type == "pypi" and b"No matching distribution found" in result.stderr
            hint = (
                " pip found no matching prebuilt package. --allow-install-scripts helps only if this package "
                "has a source version for this Python."
                if no_wheel and not self.config.allow_install_scripts
                else ""
            )
            raise SandboxError(f"Package install failed (exit code {result.returncode}).{hint}")
        meta = _meta(result.stdout.decode("utf-8", "replace"))
        command = choose_command(package, meta)
        version = meta.get("version")
        if package.registry_type == "npm" and isinstance(version, str):
            version = version.partition("+")[0]  # npm leaves build metadata out of its versions.
        if not isinstance(version, str) or not is_exact_version(package.registry_type, version):
            raise SandboxError("The installed package reports no exact version.")
        return await self._finish(base, command, version)

    async def _prepare_local(self, package: PackageRef) -> Prepared:
        """Copy a filtered tar of a local Python project into the container, never a mount.

        Only the dependency list is there while the install runs with network access. The copy of
        the project goes in afterwards, so no install step can read it.
        """
        from mcp_audit.trust.local import (
            LocalError,
            build_archive,
            read_project,
            resolve_folder,
            start_command,
        )

        if not package.local_path:
            raise SandboxError("The local folder is unknown.")
        try:
            folder = resolve_folder(package.local_path)
            project = read_project(folder)
            archive = build_archive(folder, project)
            command = start_command(project)
        except LocalError as exc:
            raise SandboxError(str(exc)) from None
        base = self.config.python_image
        blocker = "" if self.config.allow_install_scripts else "--only-binary=:all:"
        self._started = True
        created = await self.docker(
            "create",
            *self._installer_flags(),
            "--entrypoint",
            "sh",
            base,
            "-c",
            _LOCAL_INSTALL,
            "mcp-audit-install",
            blocker,
            timeout=self.config.install_timeout,  # It may have to fetch the base image.
            check=False,
        )
        # `create` has its own code for this: 1 with docker, 125 with podman.
        self._refused(created, self.installer, created.returncode or 125)
        if created.returncode != 0:
            raise await self._not_started(base, created.returncode)
        await self.docker("cp", "-", f"{self.installer}:/", input=archive.requirements_tar, timeout=120)
        self.install_ran = True
        result = await self.docker(
            "start", "--attach", self.installer, timeout=self.config.install_timeout, check=False
        )
        if result.returncode != 0:
            hint = (
                ""
                if self.config.allow_install_scripts
                else " Source builds are disabled; --allow-install-scripts enables them."
            )
            raise SandboxError(f"Dependency install failed (exit code {result.returncode}).{hint}")
        await self.docker("cp", "-", f"{self.installer}:/", input=archive.tar, timeout=120)
        prepared = await self._finish(base, command, project.version)
        if archive.skipped:
            extra = len(archive.skipped) - 20
            prepared.notes = [
                f"Left out of the copy ({len(archive.skipped)}): "
                + ", ".join(archive.skipped[:20])
                + (f" and {extra} more" if extra > 0 else "")
            ]
        return prepared

    async def _finish(self, base: str, command: list[str], version: str | None) -> Prepared:
        """Commit the install container as the run image."""
        # Without a name, so that it takes none away. The label is what the clean-up looks for.
        changes = (f"USER {SERVER_USER}", f"WORKDIR {HOME}", f"ENV HOME={HOME}", f"LABEL {self.label}")
        options = [option for change in changes for option in ("--change", change)]
        committed = await self.docker("commit", *options, self.installer, timeout=120)
        image = committed.stdout.decode("utf-8", "replace").strip()
        if _ID.fullmatch(image) is None:
            raise SandboxError("The runtime returned no id for the run image.")
        # Of the image that was used, not of what the name stands for by now.
        used = await self.docker("inspect", "--format", "{{.Image}}", self.installer, check=False)
        digest = await self.docker(
            "image",
            "inspect",
            "--format",
            "{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}",
            used.stdout.decode("utf-8", "replace").strip(),
            check=False,
        )
        exact = _DIGEST.search(digest.stdout.decode("utf-8", "replace"))
        return Prepared(
            image=image,
            base_image=base,
            base_digest=exact[1] if exact else None,
            command=command,
            version=version,
        )

    async def start_sink(self) -> None:
        source = Path(__file__).with_name("sinkhole_agent.py").read_bytes()
        base = self.config.sink_base_image
        # Built in every run, and started by the id that the build returns: a name could stand for
        # another image. The runtime's cache makes this quick.
        build = ("build", "--quiet", "--label", LABEL, *_NO_PROXY_BUILD_ARGS, "-")
        built = await self.docker(*build, input=sink_context(source, base), timeout=300, check=False)
        image = built.stdout.decode("utf-8", "replace").strip()
        if built.returncode != 0:
            there = await self.docker("image", "inspect", base, check=False)
            state = "was not found and could not be pulled"
            if there.returncode == 0:
                state = "is there, but the first build also has to download packages"
            code = f"exit code {built.returncode}"
            raise SandboxError(f"The recorder could not be built ({code}). Its base image {base} {state}.")
        if _ID.fullmatch(image) is None:
            raise SandboxError("The runtime returned no id for the recorder's image.")
        self._started = True
        started = await self.docker(
            "run",
            "--detach",
            "--name",
            self.sink,
            *self.labels,
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_ADMIN",
            "--cap-add",
            "NET_RAW",
            "--security-opt",
            "no-new-privileges",
            "--memory",
            "128m",
            "--pids-limit",
            "64",
            *_NO_PROXY_ENV,
            image,
            check=False,
        )
        self._refused(started, self.sink)
        self.sink_id = started.stdout.decode("utf-8", "replace").strip()
        if started.returncode != 0 or _ID.fullmatch(self.sink_id) is None:
            raise SandboxError(f"The recorder could not be started (exit code {started.returncode}).")
        # The server joins this network, so it has to be the closed one before the server starts.
        network = await self.docker("inspect", "--format", "{{.HostConfig.NetworkMode}}", self.sink_id)
        if network.stdout.strip() != b"none":
            raise SandboxError("The recorder's network is not the closed one; the server was not started.")
        with anyio.move_on_after(20):
            while True:
                logs = await self.docker("logs", self.sink_id, check=False)
                _, _, status = parse_sink_log(logs.stdout.decode("utf-8", "replace"), 0)
                if status is not None:
                    if status.get("kind") != "ready":
                        raise SandboxError("Network sinkhole failed to set up; the server was not started.")
                    self.ipv6 = status.get("ipv6") is True
                    return
                await anyio.sleep(0.2)
        raise SandboxError("Network sinkhole did not become ready; the server was not started.")

    def server_parameters(
        self, prepared: Prepared, args: Sequence[str], env: dict[str, str]
    ) -> StdioServerParameters:
        """The stdio command that runs the server inside the sandbox via the runtime CLI."""
        self._started = True  # By whoever uses these parameters.
        docker_args = [
            "run",
            "--interactive",
            "--name",
            self.server,
            *self.labels,
            *_NO_LOG,
            "--network",
            f"container:{self.sink_id}",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            SERVER_USER,
            "--workdir",
            HOME,
            "--memory",
            str(self.config.memory),
            "--cpus",
            str(self.config.cpus),
            "--pids-limit",
            str(self.config.pids_limit),
            *_NO_PROXY_ENV,
            "--env",
            f"HOME={HOME}",
        ]
        for key, value in sorted(env.items()):
            docker_args += ["--env", f"{key}={value}"]
        docker_args += ["--entrypoint", prepared.command[0], prepared.image, *prepared.command[1:], *args]
        return StdioServerParameters(command=self.binary, args=docker_args, env=self.env)

    async def attest(self) -> tuple[list[str], str]:
        """The server container's isolation as the runtime reports it: the facts, and what isn't confirmed.

        Asked as soon as the container exists. If more than the limits differs, it is stopped at once.
        """
        asked = "\n".join(template for template, _, _ in _ISOLATION.values())
        deadline = anyio.current_time() + ATTEST_SECONDS
        while not (found := await self._ids("ps", "--all", "--filter", f"name={self.server}")):
            if anyio.current_time() > deadline:
                self.stopped_early = True
                return [], "The server's container was not found, so its isolation could not be checked."
            await anyio.sleep(0.05)
        self.server_id = found[0]
        result = await self.docker("inspect", "--format", asked, self.server_id, check=False)
        parts = result.stdout.decode("utf-8", "replace").strip().split("\n")
        limits = f"{self.config.memory} {self.config.cpus * 10**9} {self.config.pids_limit}"
        ours = {"Network": {f"container:{self.sink_id}"}, "Limits": {limits}}
        facts, doubts, loose = [], [], ""
        if result.returncode != 0 or len(parts) != len(_ISOLATION):
            doubts.append("The isolation settings could not be read back.")
        else:
            for part, (label, (_, wanted, text)) in zip(parts, _ISOLATION.items(), strict=True):
                if part in (wanted or ours[label]):
                    facts.append(f"{label}: {text}.")
                elif label == "Limits":  # Opens nothing, so the server goes on.
                    loose = "The runtime reports other memory, CPU or process limits than were asked for."
                elif label == "Host mounts":
                    doubts.append("The container has a mount. An image can bring volumes of its own, ")
                    doubts[-1] += "and writes into them cannot be recorded."
                else:
                    doubts.append(f"{label}: the runtime reports something else than was asked for.")
        if doubts:
            self.stopped_early = True
            killed = await self.docker("kill", self.server_id, check=False)
            doubts.append(
                "The server was stopped before the session began."
                if killed.returncode == 0
                else "No session was begun, but the runtime did not confirm that the server was stopped."
            )
        return facts, " ".join(filter(None, [*doubts, loose]))

    async def ended(self) -> str:
        """How the server ended before it was stopped, or "" while it runs."""
        asked = "{{.State.Status}} {{.State.ExitCode}}"
        result = await self.docker("inspect", "--format", asked, self.server_id, check=False)
        state = _STATE.fullmatch(result.stdout.decode("utf-8", "replace"))
        if result.returncode != 0 or state is None:
            return "It could not be read whether the server still ran."
        if state[1] == "created":
            return f"The server could not be started (exit code {state[2]})."
        ended = f"The server ended by itself with code {state[2]}, so it was not observed to the end."
        return "" if state[1] == "running" else ended

    async def snapshot(self) -> PhaseRecord:
        """Changes and egress attempts since the previous snapshot.

        `docker diff` is cumulative against the image, so a file already reported
        keeps its code when it is written again, and one added then removed simply
        vanishes. Paths seen before and now absent are reported as deleted. While
        the server runs, size and mtime of every changed path are compared too,
        which catches rewrites; any path that could not be checked marks the phase
        as not fully checked. What can't be read becomes a gap and never drops what
        the other parts saw; without the writes or the network it raises Unrecorded,
        which carries the rest. Only at the end counts what was seen as reported.
        """
        gaps: list[str] = []
        seen = replace(self._seen)  # Kept only at the end: a time limit can stop this at every await.
        changes, complete, truncated = await self._changes(gaps, seen)
        unreadable = any(gap.startswith(_NO_WRITES) for gap in gaps)
        log = await self._read("logs", self.sink_id)
        running = await self._read("inspect", "--format", "{{.State.Running}}", self.sink_id)
        events: list[NetworkEvent] = []
        whole = False
        if log is not None:
            # What comes after a hole could belong to an earlier phase, so only the lines before it count.
            start, whole = _before_hole(log, seen.last_seq)
            events, seen.last_seq, _ = parse_sink_log(start, seen.last_seq, seen.opened)
        if not whole or (running or "").strip() != "true":
            gaps.append("The network recorder stopped or could not be read.")
            unreadable = True
        self._seen = seen
        record = PhaseRecord(changes, truncated, events, complete, gaps)
        if unreadable:
            raise Unrecorded(record)
        return record

    async def _read(self, *args: str) -> str | None:
        """What a command prints, or None if it fails or takes too long."""
        try:
            result = await self.docker(*args, check=False)
        except SandboxError:
            return None
        return result.stdout.decode("utf-8", "replace") if result.returncode == 0 else None

    async def _changes(self, gaps: list[str], seen: _Seen) -> tuple[list[FileChange], bool, int]:
        """The file changes since the previous snapshot, if rewrites were checked, and how many are cut."""
        output = await self._read("diff", self.server_id)
        if output is None:
            gaps.append(f"{_NO_WRITES} (docker diff).")
            return [], False, 0
        if odd := sum(1 for line in output.splitlines() if not re.match(r"[ACD] /", line)):
            # A name with a line break makes every border uncertain, so no entry counts.
            gaps.append(f"{_NO_WRITES}: {odd} line(s) of the list can't be read.")
            return [], False, 0
        current = {c.path: c for c in parse_diff(output)}
        present = diff_paths(output)
        existing = sorted(path for path, c in current.items() if c.change != "deleted")
        stats = await self._stat(existing) if existing else {}
        complete = stats is not None and all(path in stats for path in existing)
        new: list[FileChange] = []
        rewritten: list[FileChange] = []
        for path, change in current.items():
            known = path in self._seen.stats
            if path in self._seen.changes and not known and change.change != "deleted":
                complete = False  # no earlier size/mtime to compare: a rewrite here is unknowable
            moved = stats is not None and path in stats and known and self._seen.stats[path] != stats[path]
            if self._seen.changes.get(path) != change.change:
                new.append(change)
            elif moved and change.change != "deleted":
                directory = stats is not None and stats[path].startswith("directory|")
                rewritten.append(change.model_copy(update={"entries_only": directory}))
        for path, earlier in self._seen.changes.items():
            if path not in present and earlier != "deleted":
                # Created in an earlier phase and removed since: a deletion, not churn.
                new.append(
                    FileChange(
                        path=path, change="deleted", in_home=path == HOME or path.startswith(HOME + "/")
                    )
                )
        lasting = {c.path for c in new} | {c.path for c in rewritten if not c.entries_only}
        explained = _folders_of(lasting)
        for change in rewritten:
            # A directory only counts on its own when no child change explains it.
            if not change.entries_only or change.path not in explained:
                new.append(change)
        new = [
            c.model_copy(update={"link": (stats or {}).get(c.path, "").startswith("symbolic")}) for c in new
        ]
        if stats is None:  # The server is stopped. The listing doesn't say what is a link now.
            folders = {posixpath.dirname(path) for path, c in current.items() if c.change != "deleted"}
            for path in (f"{HOME}/{place}" for place in (*HARMLESS, ".npm")):
                if path not in current or current[path].change == "deleted" or path in folders:
                    continue
                link, listed = await self._is_link(path), self._seen.changes.get(path) in (None, "deleted")
                before = self._seen.stats.get(path)
                if link is None or (link and not listed and before is None):
                    # Reported as a write it would accuse the server, or a tool, of nothing seen.
                    gaps.append(
                        f"It could not be read whether {path.removeprefix(HOME + '/')} became a link."
                    )
                    continue
                if link and (listed or not str(before).startswith("symbolic")):
                    new = [c for c in new if c.path != path]
                    new.append(current[path].model_copy(update={"link": True}))
        # Writes outside home come first, so that the limit cuts them last.
        new.sort(key=lambda c: (c.in_home, c.entries_only, c.path))
        kept = {path: change for path, change in self._seen.changes.items() if path in present}
        seen.changes = kept | {path: c.change for path, c in current.items()}
        # What was not checked now is unknown in the next phase, too: a change in between is not its doing.
        seen.stats = {} if stats is None else stats
        return new[:MAX_CHANGES], complete, max(0, len(new) - MAX_CHANGES)

    async def _is_link(self, path: str) -> bool | None:
        """Whether a path of the stopped server is a link; None if that can't be read."""
        command, start = [self.binary, "cp", f"{self.server_id}:{path}", "-"], b""
        try:
            with anyio.fail_after(60):
                async with await anyio.open_process(
                    command, stdin=DEVNULL, stderr=DEVNULL, env=self.env
                ) as copy:
                    # Only the first header matters; what follows can be as large as the server likes.
                    while copy.stdout is not None and len(start) < MAX_TAR_START:
                        try:
                            start += await copy.stdout.receive()
                        except anyio.EndOfStream:
                            break
                    with suppress(ProcessLookupError):
                        copy.kill()
            with tarfile.open(fileobj=io.BytesIO(start), mode="r:") as tar:
                first = tar.next()
        except (OSError, tarfile.TarError):  # TimeoutError is an OSError, too.
            return None
        return first.issym() if first is not None else None

    async def recorder_gap(self) -> tuple[str, list[NetworkEvent]]:
        """Stop the network recorder after the last snapshot and check its log as a whole.

        Returns what is wrong with it, and the attempts that no snapshot has reported.
        """
        stopped = await self._read("stop", "--time", "5", self.sink_id)
        trouble = "The network recorder could not be stopped. " if stopped is None else ""
        output = await self._read("logs", self.sink_id)
        if output is None:
            return f"{trouble}The network record could not be read at the end.", []
        late, _, _ = parse_sink_log(output, self._seen.last_seq, self._seen.opened)
        gap = sink_log_gap(output) or ("has attempts after the last snapshot" if late else "")
        return trouble + (f"The network record {gap}." if gap else ""), late

    async def _stat(self, paths: list[str]) -> dict[str, str] | None:
        """Size and mtime of paths inside the running server, in bounded batches.

        Returns None when coverage cannot be complete: the server is not running,
        or there are more paths than MAX_STAT_PATHS. Paths missing from the result
        (for example removed between diff and stat) leave coverage incomplete.
        """
        if len(paths) > MAX_STAT_PATHS:
            return None
        stats: dict[str, str] = {}
        for start in range(0, len(paths), STAT_BATCH):
            asked = ("stat", "--printf", "%F\\t%s\\t%y\\t%n\\n", "--", *paths[start : start + STAT_BATCH])
            command = ("exec", *_NO_PROXY_ENV, "--user", SERVER_USER, self.server_id, *asked)
            try:
                result = await self.docker(*command, check=False, timeout=30)
            except SandboxError:  # What the batches before have measured stays.
                return stats or None
            batch = parse_stat(result.stdout.decode("utf-8", "replace"))
            if result.returncode != 0 and not batch:
                return stats or None
            stats.update(batch)
        return stats

    async def stop_server(self) -> None:
        """Stop the server. Only its confirmed end makes the next snapshot the last one."""
        await self.docker("stop", "--time", "2", self.server_id, check=False, timeout=30)
        state = await self.docker("inspect", "--format", "{{.State.Status}}", self.server_id, check=False)
        if state.returncode != 0 or state.stdout.strip() != b"exited":
            raise SandboxError("the runtime did not confirm that the server had ended.")


def _meta(stdout: str) -> dict[str, object]:
    for line in reversed(stdout.splitlines()):
        if line.startswith("MCPAUDIT_META="):
            try:
                value = json.loads(line.removeprefix("MCPAUDIT_META="))
                json.dumps(value, ensure_ascii=False).encode()  # Not every escape is a character.
            except (ValueError, RecursionError):
                break
            if isinstance(value, dict):
                return value
    raise SandboxError("Installed package metadata could not be read.")
