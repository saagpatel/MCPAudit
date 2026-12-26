"""Resolve a target to its published metadata and check server.json and its namespace.

Targets are an official MCP Registry name, an npm or PyPI package, or a remote
URL. Resolution only reads public registry metadata over HTTPS; it never reads
local configuration.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from typing import Annotated, Any, Literal, cast
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from mcp_audit.trust.models import Check, CheckStatus, EnvVar, PackageRef, RemoteRef, Resolution, TargetKind
from mcp_audit.trust.shown import shown

DEFAULT_REGISTRY_URL = "https://registry.modelcontextprotocol.io"
NPM_URL = "https://registry.npmjs.org"
PYPI_URL = "https://pypi.org"
USER_AGENT = "mcp-audit-trust (+https://github.com/saagpatel/MCPAudit)"
FETCH_TIMEOUT = 15.0
MAX_METADATA_BYTES = 8 * 1024 * 1024
SYNTHETIC_VALUE = "mcpaudit-synthetic"
SEARCH_PAGES = 3
LAUNCH_PLACEHOLDER = "<set-me>"

_SERVER_NAME = re.compile(r"^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$")
_NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$")
_PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]*$")
_EXACT = {
    "npm": re.compile(
        r"(?:0|[1-9][0-9]{0,14})(?:\.(?:0|[1-9][0-9]{0,14})){2}"
        r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    ),
    "pypi": re.compile(r"[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?"),
}
# Packages are only ever fetched from these registries, whatever an entry says.
_BASE_URLS = {"npm": NPM_URL, "pypi": PYPI_URL}
_STATUS_CHECK: dict[str, CheckStatus] = {"active": "pass", "deprecated": "warn", "deleted": "fail"}
# A whole name: what follows is no part of a name, apart from the end of a sentence or comment.
_PYPI_MARKER = re.compile(
    r"mcp-name:\s*([A-Za-z0-9.-]+/[A-Za-z0-9._-]*?[A-Za-z0-9_-])(?=-->|\.*(?![\w./%@~\\-]))"
)
_HOST = re.compile(r"(?:[^\x00-\x7f]|[A-Za-z0-9_.:%-])+")
_PLACEHOLDER = re.compile(r"\{[^{}]*\}")


class TargetError(ValueError):
    """A target or published value is refused. The message never repeats it: it could hold a secret."""


class Unusable(Exception):
    """No sound answer came; the text never repeats it. Only `Resolver.resolve` catches this."""


class FetchError(Exception):
    """What the fetcher raises. Past `Resolver.fetch` it is always HTTP 404: not there."""

    def __init__(self, url: str, status: int | None, reason: str) -> None:
        super().__init__(f"{reason} ({url})")
        self.url, self.status, self.reason = url, status, reason


Fetcher = Callable[[str], Any]


@dataclass(frozen=True)
class Target:
    kind: TargetKind
    name: str
    version: str | None = None


def parse_target(raw: str) -> Target:
    """Parse `registry:NAME[@V]`, `npm:PKG[@V]`, `pypi:PKG[==V]`, `local:PATH`, or an https:// URL.

    Unprefixed values are accepted when unambiguous: URLs, `@scope/pkg` (npm),
    and reverse-DNS `namespace/name` (registry).
    """
    value = raw.strip()
    try:
        value.encode()
    except UnicodeEncodeError:
        raise TargetError("The target is not valid Unicode.") from None
    if not value:
        raise TargetError("Target is empty.")
    prefix, sep, rest = value.partition(":")
    if value.startswith(("https://", "http://")):
        return Target("url", checked_url(value))
    if sep and prefix == "local":
        if not rest.strip():
            raise TargetError("local: needs a folder path, for example local:./my-server.")
        return Target("local", rest.strip())
    if sep and prefix in {"registry", "npm", "pypi"}:
        kind, value = cast(TargetKind, prefix), rest
    elif value.startswith("@"):
        kind = "npm"
    elif _SERVER_NAME.fullmatch(value.split("@", 1)[0]) and "." in value.split("/", 1)[0]:
        kind = "registry"
    else:
        raise TargetError(
            "Cannot tell what the target is. "
            "Use registry:NAME, npm:PACKAGE, pypi:PACKAGE, local:PATH, or an https:// URL."
        )
    if kind == "registry":
        name, at, version = value.partition("@")
        if not _SERVER_NAME.fullmatch(name):
            raise TargetError("That is not a registry server name (namespace/name).")
        if at and not _VERSION.fullmatch(version):
            raise TargetError("That is not an exact version.")
        return Target("registry", name, version or None)
    if kind == "npm":
        scoped = value.startswith("@")
        head, at, version = value[1:].partition("@") if scoped else value.partition("@")
        name = ("@" + head) if scoped else head
    else:
        name, at, version = value.partition("==" if "==" in value else "@")
    _check_package_name(kind, name, version if at else None)
    return Target(kind, name, version or None)


def target_digest(target: Target) -> str:
    return sha256(f"{target.kind} {canonical_name(target)}".encode()).hexdigest()


def target_key(target: Target) -> str:
    """The one name of a target: for its folder, its client entry and its permissions."""
    name = (urlsplit(target.name).hostname or "") if target.kind == "url" else canonical_name(target)
    short = re.sub(r"[^A-Za-z0-9_-]+", "-", shown(name).rsplit("/", 1)[-1]).strip("-")[:64].rstrip("-")
    return f"{short or 'server'}-{target_digest(target)[:16]}"


def canonical_name(target: Target) -> str:
    """One spelling per target. The version is left out: another one is what drift is about."""
    if target.kind == "url":
        return _normal_url(target.name) or target.name
    if target.kind == "local":  # However it was typed, and from whichever folder.
        return os.path.realpath(os.path.expanduser(target.name))
    return re.sub(r"[-_.]+", "-", target.name).lower() if target.kind == "pypi" else target.name


def _check_package_name(kind: str, name: str, version: str | None) -> None:
    if not (_NPM_NAME if kind == "npm" else _PYPI_NAME).fullmatch(name):
        raise TargetError(f"The package identifier is not a plain {kind} name.")
    if version not in {None, "latest"} and not is_exact_version(kind, version):
        raise TargetError(
            "The package version is not an exact version such as 1.2.3 "
            "(ranges, tags other than latest, and PyPI epochs and local versions are not supported)."
        )


def validate_package(package: PackageRef) -> None:
    """Refuse identifiers that npm or pip would read as URLs, paths, or option flags."""
    _check_package_name(package.registry_type, package.identifier, package.version)
    # Docker ends a name at the first "=", so such a name could set another variable.
    if any("=" in var.name or not var.name.isprintable() for var in package.env):
        raise TargetError("The package declares an environment variable with a malformed name.")


def checked_url(value: str) -> str:
    """The address unchanged, or a TargetError. Checked as text first: urlsplit drops tabs and line breaks."""
    try:
        parts = urlsplit(value)
        host, port = parts.hostname or "", parts.port
        host.encode("idna")  # Refuses empty and overlong labels.
    except ValueError:
        raise TargetError("Remote URL is malformed (host or port).") from None
    if "@" in parts.netloc:
        raise TargetError("Remote URLs must not carry credentials.")
    if parts.scheme != "https" and not (parts.scheme == "http" and host in {"localhost", "127.0.0.1", "::1"}):
        raise TargetError("Remote URLs must use https:// (http:// is accepted for loopback only).")
    if "?" in value or "#" in value:
        raise TargetError("Remote URLs must not carry a query or fragment; they can hold credentials.")
    if not host:
        raise TargetError("Remote URL has no host.")
    if not value.isprintable() or " " in value or port == 0 or not _HOST.fullmatch(host):
        raise TargetError("Remote URL is malformed (host or port).")
    return value


class _AllowlistRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, hosts: frozenset[str]) -> None:
        self.hosts = hosts

    def redirect_request(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> urllib.request.Request | None:
        parts = urlsplit(newurl)
        if parts.scheme != "https" or parts.hostname not in self.hosts:
            raise Unusable("An answer redirects to a host that is not allowed.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def https_fetcher(allowed_hosts: frozenset[str]) -> Fetcher:
    """Bounded HTTPS JSON reads from an explicit host allowlist."""
    opener = urllib.request.build_opener(_AllowlistRedirects(allowed_hosts))

    def fetch(url: str) -> Any:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname not in allowed_hosts:
            raise FetchError(url, None, "host is not an allowed metadata host")
        request = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
        )
        try:
            with opener.open(request, timeout=FETCH_TIMEOUT) as response:
                raw = response.read(MAX_METADATA_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise FetchError(url, exc.code, f"HTTP {exc.code}") from None
        except (http.client.HTTPException, OSError, ValueError) as exc:
            raise FetchError(url, None, type(exc).__name__) from None
        if len(raw) > MAX_METADATA_BYTES:
            raise Unusable("An answer exceeded the metadata size cap.")
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise Unusable("An answer was not JSON.") from None

    return fetch


def default_fetcher(registry_url: str = DEFAULT_REGISTRY_URL) -> Fetcher:
    hosts = {urlsplit(registry_url).hostname or "", "registry.npmjs.org", "pypi.org"}
    return https_fetcher(frozenset(h for h in hosts if h))


def _str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _prose(value: object, limit: int = 600) -> str | None:
    """Published free text, redacted and bounded before it reaches a card."""
    text = _str(value)
    return shown(text)[:limit] if text else None


def _dict(value: object) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    return list(value) if isinstance(value, list) else []


_Text = Annotated[str, Field(min_length=1)]


class _Published(BaseModel):
    """Part of a registry entry. Unknown fields are ignored; a known one given as null is malformed."""

    model_config = ConfigDict(strict=True)

    @model_validator(mode="before")
    @classmethod
    def _no_null(cls, data: Any) -> Any:
        if isinstance(data, dict) and any(data.get(name, "") is None for name in cls.model_fields):
            raise TargetError("A field is null.")
        return data


class _Argument(_Published):
    type: Literal["positional", "named"]
    name: _Text | None = None
    value: str | None = None
    default: str | None = None
    isRequired: bool = False

    @model_validator(mode="after")
    def _usable(self) -> _Argument:
        if self.type == "named" and self.name is None:
            raise TargetError("A named argument has no name.")
        if "\0" in f"{self.name}{self.value}{self.default}":
            raise TargetError("An argument holds a null character.")
        return self


class _Variable(_Published):
    name: _Text
    description: str | None = None
    value: str | None = None
    default: str | None = None
    isRequired: bool = False
    isSecret: bool = False


class _Transport(_Published):
    type: Literal["stdio", "streamable-http", "sse"]


class _Package(_Published):
    registryType: _Text
    registryBaseUrl: _Text | None = None
    identifier: _Text
    version: _Text | None = None
    runtimeHint: str | None = None
    transport: _Transport
    packageArguments: list[_Argument] = []
    environmentVariables: list[_Variable] = []

    @model_validator(mode="after")
    def _plain(self) -> _Package:
        base = self.registryBaseUrl
        if base is not None and (self.registryType in _BASE_URLS or base in _BASE_URLS.values()):
            if _BASE_URLS.get(self.registryType) != base:
                raise TargetError("The registry address is not the public one of the registry type.")
        if self.registryType in _BASE_URLS:
            validate_package(_package(self.model_dump(exclude_none=True)))
        return self


class _Remote(_Published):
    type: Literal["streamable-http", "sse"] = "streamable-http"
    url: _Text

    @model_validator(mode="after")
    def _plain(self) -> _Remote:
        checked_url(_PLACEHOLDER.sub("1", self.url))  # A template is reported later, not contacted.
        return self


class _Repository(_Published):
    url: str = ""


class _Named(_Published):
    name: Annotated[str, Field(pattern=_SERVER_NAME.pattern)]


class _Entry(_Named):
    """A whole registry entry, checked before any part of it is chosen, looked up or shown."""

    title: str = ""
    description: str = ""
    version: _Text | None = None
    repository: _Repository = _Repository()
    packages: list[_Package] = []
    remotes: list[_Remote] = []


class _Official(_Published):
    status: Literal["active", "deprecated", "deleted"] | None = None
    isLatest: bool = True


class _Meta(_Published):
    official: _Official = Field(default=_Official(), alias="io.modelcontextprotocol.registry/official")


class _Answer(_Published):
    """The registry's answer about one server."""

    server: _Entry
    meta: _Meta = Field(default=_Meta(), alias="_meta")


class _Hit(_Published):
    server: _Named


class _More(_Published):
    nextCursor: str = ""


class _Page(_Published):
    """A search result. Of a stranger's entry only the name has to be sound."""

    servers: list[_Hit]
    metadata: _More = _More()


class _Release(BaseModel):
    """What npm or PyPI says about one release. PyPI sends null for texts that were not given."""

    model_config = ConfigDict(strict=True)

    name: str
    version: str
    mcpName: str = "-"
    scripts: dict[str, str] = {}
    description: str | None = None
    summary: str | None = None
    project_urls: dict[str, str] | None = None
    repository: str | dict[str, str] | None = None


def _check(model: type[BaseModel], data: object, what: str) -> None:
    """Raise Unusable, with where and why in our own words, unless all of the data fits."""
    try:
        model.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        reason = str(first["ctx"]["error"]) if first["type"] == "value_error" else "Unexpected type or value."
        # The keys below a field of a release come from outside; the rest has only our field names.
        where = first["loc"][:1] if model is _Release else first["loc"]
        at = ".".join(map(str, where)) or "top level"
        raise Unusable(f"{what} is malformed, so none of it is used ({at}: {reason.rstrip('.')}).") from None


class Resolver:
    def __init__(self, fetch: Fetcher, registry_url: str = DEFAULT_REGISTRY_URL) -> None:
        # Everything published passes here once, before anything is read from it.
        def fetch_whole(url: str) -> Any:
            try:
                value = fetch(url)
                json.dumps(value, ensure_ascii=False).encode()
            except FetchError as exc:
                if exc.status == 404:
                    raise
                raise Unusable(f"A registry could not be reached or read ({exc.reason}).") from None
            except (RecursionError, UnicodeEncodeError):
                raise Unusable("An answer was nested too deeply or not valid Unicode.") from None
            return value

        self.fetch: Fetcher = fetch_whole
        self.registry_url = registry_url.rstrip("/")

    def resolve(self, raw: str) -> Resolution:
        target = parse_target(raw)
        # A name such as password-store before "==" would read as the label of a credential.
        typed = raw.replace("==", "@") if target.kind == "pypi" else raw
        resolution = Resolution(input=typed, kind=target.kind, target_sha256=target_digest(target))
        resolution.client_key = target_key(target)
        try:
            self._resolve(resolution, target)
        except Unusable as exc:
            # With nothing left to run or contact, the card is incomplete at best.
            resolution.checks.append(Check(id="metadata.unusable", status="unknown", summary=str(exc)))
            resolution.package = resolution.remote = None
        return resolution

    def _resolve(self, resolution: Resolution, target: Target) -> None:
        if target.kind == "registry":
            resolution.server_name = target.name
            entry = self._registry_entry(resolution, target.name, target.version)
            if entry is not None:
                self._apply_server_json(resolution, entry)
                self._check_package(resolution)
        elif target.kind in {"npm", "pypi"}:
            self._from_package(resolution, target)
        elif target.kind == "local":
            self._from_local(resolution, target.name)
        else:
            resolution.remote = RemoteRef(type="streamable-http", url=target.name)
            self._from_url(resolution, target.name)

    # Local folder --------------------------------------------------------------

    def _from_local(self, resolution: Resolution, raw: str) -> None:
        from mcp_audit.trust.local import read_project, resolve_folder

        folder = resolve_folder(raw)
        project = read_project(folder)
        resolution.input = f"local:{folder.name}"
        resolution.server_name = project.name
        resolution.server_version = project.version
        resolution.description = _prose(project.description)
        resolution.package = PackageRef(
            registry_type="local",
            identifier=project.name,
            version=project.version,
            transport="stdio",
            local_path=str(folder),
        )
        resolution.checks.append(
            Check(
                id="local.copy",
                status="info",
                summary="Local folder: copied, never mounted. Secret-looking files, .git and .venv are "
                "left out, and no registry or publisher claim is checked.",
            )
        )

    # Registry ------------------------------------------------------------------

    def _registry_entry(
        self, resolution: Resolution, name: str, version: str | None, *, claimed: bool = False
    ) -> dict[str, Any] | None:
        path = f"{quote(name, safe='')}/versions/{quote(version or 'latest', safe='')}"
        url = f"{self.registry_url}/v0.1/servers/{path}"
        try:
            payload = self.fetch(url)
        except FetchError:
            resolution.registry_listed = False
            summary = f"{name} is not in the MCP Registry."
            if claimed:
                summary = f"The package claims registry name {name}, which the MCP Registry does not list."
            status: CheckStatus = "warn" if claimed else "fail"
            resolution.checks.append(Check(id="registry.listed", status=status, summary=summary))
            return None
        _check(_Answer, payload, "The registry's answer")
        server = payload["server"]
        if server["name"] != name:
            raise Unusable(f"Asked the registry for {name}, but it answered for another name.")
        if version not in {None, "latest", server.get("version")}:
            raise Unusable("The registry answered for another version than the one asked for.")
        resolution.registry_listed = True
        resolution.checks.append(
            Check(id="registry.listed", status="pass", summary=f"Listed in the MCP Registry as {name}.")
        )
        _status_checks(resolution, payload, check_latest=version is None)
        return cast(dict[str, Any], server)

    def _apply_server_json(self, resolution: Resolution, server: dict[str, Any]) -> None:
        name = _str(server.get("name"))
        resolution.server_name = name
        resolution.server_version = _str(server.get("version"))
        resolution.title = _prose(server.get("title"), 200)
        resolution.description = _prose(server.get("description"))
        resolution.repository_url = _str(_dict(server.get("repository")).get("url"))
        resolution.checks.extend(schema_checks(server))
        packages = [_package(raw) for raw in _list(server.get("packages"))]
        remotes = [r for r in (_remote(raw) for raw in _list(server.get("remotes"))) if r is not None]
        if resolution.kind in {"npm", "pypi"} and resolution.package is not None:
            mine = resolution.package
            listed = next(
                (
                    p
                    for p in packages
                    if p.registry_type == mine.registry_type
                    and _same_package(mine.registry_type, p.identifier, mine.identifier)
                ),
                None,
            )
            resolution.checks.append(
                Check(
                    id="registry.lists_package",
                    status="pass" if listed else "fail",
                    summary=(
                        f"{name} lists {mine.registry_type} package {mine.identifier}."
                        if listed
                        else f"{name} does not list {mine.registry_type} package {mine.identifier}; "
                        "the package claims a registry identity it is not part of."
                    ),
                )
            )
            if listed is not None:
                mine.transport, mine.runtime_hint = listed.transport, listed.runtime_hint
                mine.env, mine.arguments = listed.env, listed.arguments
                mine.launch_arguments = listed.launch_arguments
        elif resolution.kind == "registry":
            runnable = [p for p in packages if p.registry_type in {"npm", "pypi"} and p.transport == "stdio"]
            resolution.package = runnable[0] if runnable else packages[0] if packages else None
            if resolution.package is None and remotes:
                resolution.remote = next((r for r in remotes if r.type == "streamable-http"), remotes[0])
        if name:
            resolution.checks.extend(namespace_checks(name, resolution.repository_url, remotes))

    # Packages ------------------------------------------------------------------

    def _from_package(self, resolution: Resolution, target: Target) -> None:
        kind = cast(Literal["npm", "pypi"], target.kind)
        data = self._release(resolution, kind, target.name, target.version)
        if data is None:
            return
        resolution.package = PackageRef(
            registry_type=kind,
            identifier=target.name,
            version=data["version"],
            transport="stdio",
            install_scripts=npm_install_scripts(data) if kind == "npm" else [],
        )
        resolution.description = _prose(data.get("description" if kind == "npm" else "summary"))
        if kind == "npm":
            resolution.repository_url = _npm_repository(data)
        else:
            urls = _dict(data.get("project_urls"))
            resolution.repository_url = _str(urls.get("Source")) or _str(urls.get("Repository"))
        markers = _markers(kind, data)
        marker = next(iter(markers)) if len(markers) == 1 else ""
        if not _SERVER_NAME.fullmatch(marker):
            resolution.checks.append(
                Check(
                    id="registry.identity",
                    status="warn" if markers else "info",
                    summary=f"Package declares no {'single valid ' if markers else ''}MCP Registry "
                    "name, so publisher identity is unverified.",
                )
            )
            return
        resolution.checks.append(
            Check(id="registry.identity", status="pass", summary=f"Package declares registry name {marker}.")
        )
        entry = self._registry_entry(resolution, marker, None, claimed=True)
        if entry is not None:
            self._apply_server_json(resolution, entry)
        resolution.server_name = resolution.server_name or marker

    def _release(
        self, resolution: Resolution, kind: str, name: str, version: str | None
    ) -> dict[str, Any] | None:
        """The metadata of the one release asked for; None, with a check, for anything else."""
        # PyPI knows no latest; without a version it names one.
        exact = version if version != "latest" else None
        if kind == "npm":
            url = f"{NPM_URL}/{quote(name, safe='@/')}/{exact or 'latest'}"
        else:
            url = f"{PYPI_URL}/pypi/{name}/{f'{exact}/' if exact else ''}json"
        try:
            answer = self.fetch(url)
        except FetchError as exc:
            summary = f"{kind} {name} {version or 'latest'}: {exc.reason}."
            resolution.checks.append(Check(id="package.exists", status="fail", summary=summary))
            return None
        data = _dict(answer) if kind == "npm" else _dict(_dict(answer).get("info"))
        _check(_Release, data, "The package registry's answer")
        if not _same_package(kind, data["name"], name):
            raise Unusable("The package registry answered for another package.")
        if not is_exact_version(kind, data["version"]):
            raise Unusable("The package registry's answer names no exact version.")
        if exact not in {None, data["version"]}:
            raise Unusable("The package registry answered for another version, or spells it differently.")
        return data

    def _check_package(self, resolution: Resolution) -> None:
        """Confirm the listed package exists and points back at the registry name."""
        package = resolution.package
        if package is None:
            if resolution.remote is None:
                resolution.checks.append(
                    Check(
                        id="package.runnable",
                        status="fail",
                        summary="server.json lists no package or remote.",
                    )
                )
            return
        if package.registry_type not in {"npm", "pypi"}:
            resolution.checks.append(
                Check(
                    id="package.runnable",
                    status="unknown",
                    summary=f"{package.registry_type} packages are not run in this milestone.",
                )
            )
            return
        if not is_exact_version(package.registry_type, package.version):
            resolution.checks.append(
                Check(
                    id="package.version",
                    status="warn",
                    summary="The registry entry does not pin an exact package version.",
                )
            )
        data = self._release(resolution, package.registry_type, package.identifier, package.version)
        if data is None:
            # Without its metadata nothing says what would be installed.
            resolution.package = None
            return
        if package.registry_type == "npm":
            package.install_scripts = npm_install_scripts(data)
        # An entry without a version, or with latest, gets the release that was looked up.
        package.version = data["version"]
        resolution.checks.append(
            Check(
                id="package.exists",
                status="pass",
                summary=f"{package.registry_type} {package.identifier} {package.version} exists.",
            )
        )
        expected = resolution.server_name
        where = "package.json mcpName" if package.registry_type == "npm" else "PyPI description mcp-name"
        owned = expected is not None and expected in _markers(package.registry_type, data)
        resolution.checks.append(
            Check(
                id="namespace.package_ownership",
                status="pass" if owned else "fail",
                summary=(
                    f"{where} matches {expected}."
                    if owned
                    else f"{where} does not name {expected}; "
                    "the package does not confirm this registry entry."
                ),
            )
        )

    # Remote URLs ---------------------------------------------------------------

    def _from_url(self, resolution: Resolution, url: str) -> None:
        host = urlsplit(url).hostname or ""
        labels = host.split(".")
        resolution.checks.append(
            Check(
                id="remote.https",
                status="pass" if url.startswith("https://") else "warn",
                summary="Remote uses HTTPS."
                if url.startswith("https://")
                else "Remote is plain HTTP (loopback).",
            )
        )
        if len(labels) < 2:
            return
        namespace = ".".join(reversed(labels[-2:]))
        wanted = _normal_url(url)
        outsiders = 0
        entries: list[Any] = []
        cursor: str | None = None
        for _ in range(SEARCH_PAGES):
            query = f"search={quote(namespace, safe='')}&limit=100&version=latest"
            search = f"{self.registry_url}/v0.1/servers?{query}"
            if cursor:
                search += f"&cursor={quote(cursor, safe='')}"
            try:
                payload = self.fetch(search)
            except FetchError:
                raise Unusable("The registry does not answer a search.") from None
            _check(_Page, payload, "The registry's search result")
            entries.extend(payload["servers"])
            cursor = _dict(payload.get("metadata")).get("nextCursor")
            if not cursor:
                break
        # In a fixed order: the registry's own order must not decide the result.
        listing: list[tuple[dict[str, Any], list[str]]] = []
        unsure = bool(cursor)
        for entry in sorted(entries, key=lambda entry: str(entry["server"]["name"])):
            server = entry["server"]
            remotes = [r for r in (_remote(raw) for raw in _list(server.get("remotes"))) if r is not None]
            types = [r.type for r in remotes if _normal_url(r.url) == wanted]
            listed = bool(types)
            if not namespace_covers(server["name"], host):
                # Anyone can list any URL; only an entry whose verified namespace owns the
                # host speaks for it.
                outsiders += listed
            elif listed:
                _check(_Answer, entry, "The registry's entry for this address")
                listing.append((entry, types))
            else:
                try:
                    _check(_Answer, entry, "")
                except Unusable:
                    unsure = True  # It could be about this address too.
        status: CheckStatus = "info"
        summary = f"No registry entry under {namespace} lists this remote"
        if listing:
            for found, _ in reversed(listing):  # So the status kept is that of the entry applied below.
                _status_checks(resolution, found, check_latest=False)
            entry, types = listing[0]
            self._apply_server_json(resolution, entry["server"])
            if resolution.remote is not None and resolution.remote.type not in types:
                resolution.remote.type = types[0]
            status, summary = "pass", f"Registry entry {resolution.server_name} lists this remote"
        elif outsiders:
            status = "warn"
            summary = f"Registry entries outside the host's namespace list this remote: {outsiders}"
        if unsure:
            status = "warn" if status == "warn" else "unknown"
            summary += ", but not every entry was read"
        resolution.registry_listed = None if unsure else bool(listing)
        resolution.checks.append(Check(id="registry.listed", status=status, summary=f"{summary}."))


def namespace_covers(name: str, host: str) -> bool:
    """Whether a reverse-DNS registry namespace owns this host (io.github.* never does)."""
    namespace = name.split("/", 1)[0].lower()
    if not namespace or namespace.startswith("io.github."):
        return False
    domain = ".".join(reversed(namespace.split(".")))
    host = host.lower()
    return host == domain or host.endswith("." + domain)


def _status_checks(resolution: Resolution, entry: dict[str, Any], *, check_latest: bool) -> None:
    """The official registry status, the same whichever way the entry was found."""
    meta = _dict(_dict(entry.get("_meta")).get("io.modelcontextprotocol.registry/official"))
    status = meta.get("status", "unknown")
    resolution.registry_status = status
    resolution.checks.append(
        Check(
            id="registry.status",
            status=_STATUS_CHECK.get(status, "unknown"),
            summary=f"Registry status of {entry['server']['name']} is {status}.",
        )
    )
    if check_latest and meta.get("isLatest") is False:
        resolution.checks.append(
            Check(id="registry.latest", status="warn", summary="Registry does not mark this as latest.")
        )


def _same_package(kind: str, left: str, right: str) -> bool:
    if kind == "pypi":
        return re.sub(r"[-_.]+", "-", left).lower() == re.sub(r"[-_.]+", "-", right).lower()
    return left.lower() == right.lower()


def is_exact_version(kind: str, version: str | None) -> bool:
    return version is not None and _EXACT[kind].fullmatch(version) is not None


def _markers(kind: str, data: dict[str, Any]) -> set[str]:
    """The registry names a release declares; an empty text stands for one that is malformed."""
    if kind == "npm":
        return {data["mcpName"]} if "mcpName" in data else set()
    text = data.get("description") or ""
    return set(_PYPI_MARKER.findall(text)) or ({""} if "mcp-name:" in text else set())


def _normal_url(url: str) -> str | None:
    """Endpoint identity: scheme, host, port, exact path and query all count.

    Returns None for URLs with credentials, which no target has, and for URLs that cannot
    be parsed (bad port, broken IPv6 literal). Both then never match.
    """
    try:
        parts = urlsplit(url)
        port = parts.port
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    if parts.username or parts.password:
        return None
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme}://{host}:{port}{parts.path or '/'}{query}"


def _package(data: dict[str, Any]) -> PackageRef:
    """A package of an entry that was checked as a whole."""
    kind = data["registryType"]
    arguments = _list(data.get("packageArguments"))
    return PackageRef(
        registry_type=kind if kind in {"npm", "pypi", "oci"} else "other",
        identifier=data["identifier"],
        version=data.get("version"),
        transport=data["transport"]["type"],
        runtime_hint=_str(data.get("runtimeHint")),
        env=[
            EnvVar(
                name=e["name"],
                required=e.get("isRequired") is True,
                secret=e.get("isSecret") is True,
                has_default="default" in e or "value" in e,
                description=_str(e.get("description")),
            )
            for e in _list(data.get("environmentVariables"))
        ],
        arguments=synthetic_arguments(arguments),
        launch_arguments=synthetic_arguments(arguments, LAUNCH_PLACEHOLDER),
    )


def synthetic_arguments(arguments: list[Any], fill: str = SYNTHETIC_VALUE) -> list[str]:
    """Build argv from declared package arguments; placeholders and required gaps get `fill`."""
    argv: list[str] = []
    for arg in map(_dict, arguments):
        value = _str(arg.get("value")) or _str(arg.get("default"))
        if value is None and arg.get("isRequired") is not True:
            continue
        value = _PLACEHOLDER.sub(fill, value) if value else fill
        if arg.get("type") == "named":
            flag = _str(arg.get("name"))
            if flag is None:
                continue
            argv.append(flag)
        argv.append(value)
    return argv


def _remote(raw: object) -> RemoteRef | None:
    data = _dict(raw)
    url = _str(data.get("url"))
    return RemoteRef(type=_str(data.get("type")) or "streamable-http", url=url) if url else None


def npm_install_scripts(data: dict[str, Any]) -> list[str]:
    scripts = _dict(data.get("scripts"))
    return sorted(k for k in ("preinstall", "install", "postinstall") if _str(scripts.get(k)))


def _npm_repository(data: dict[str, Any]) -> str | None:
    repo = data.get("repository")
    if isinstance(repo, str):
        return repo
    return _str(_dict(repo).get("url"))


def schema_checks(server: dict[str, Any]) -> list[Check]:
    """Minimal structural checks on server.json; the registry validates the rest at publish."""
    problems: list[str] = []
    name = _str(server.get("name"))
    if name is None or not _SERVER_NAME.fullmatch(name):
        problems.append("name is not namespace/name")
    if not _str(server.get("description")):
        problems.append("description is missing")
    version = _str(server.get("version"))
    if version is None or version == "latest" or not _VERSION.fullmatch(version):
        problems.append("version is missing or not exact")
    if not _list(server.get("packages")) and not _list(server.get("remotes")):
        problems.append("no packages or remotes")
    if problems:
        return [
            Check(id="server_json.shape", status="warn", summary="server.json: " + "; ".join(problems) + ".")
        ]
    return [Check(id="server_json.shape", status="pass", summary="server.json has the expected shape.")]


def namespace_checks(name: str, repository_url: str | None, remotes: list[RemoteRef]) -> list[Check]:
    """Compare the namespace's claimed owner with the repository and remote hosts.

    The registry authenticates the namespace at publish time (GitHub login for
    io.github.*, DNS or HTTP proof for reverse-DNS names). Repository URLs and
    remote hosts are free text, so a mismatch is a claim to review.
    """
    namespace = name.split("/", 1)[0].lower()
    checks: list[Check] = []
    malformed = False
    if namespace.startswith("io.github."):
        owner = namespace.removeprefix("io.github.")
        try:
            repo = urlsplit(repository_url or "")
            repo_host = repo.hostname
        except ValueError:
            repo, repo_host = urlsplit(""), None
            if repository_url is not None:
                checks.append(
                    Check(id="namespace.repository", status="warn", summary="Repository URL is malformed.")
                )
                repository_url = None
                malformed = True
        repo_owner = repo.path.strip("/").split("/", 1)[0].lower() if repo_host == "github.com" else None
        if malformed:
            pass
        elif repository_url is None:
            checks.append(
                Check(id="namespace.repository", status="warn", summary="No repository URL declared.")
            )
        elif repo_owner == owner:
            checks.append(
                Check(
                    id="namespace.repository",
                    status="pass",
                    summary=f"Repository owner matches GitHub namespace {owner}.",
                )
            )
        else:
            checks.append(
                Check(
                    id="namespace.repository",
                    status="warn",
                    summary=f"Namespace owner {owner} does not match the repository's owner.",
                )
            )
        domain = None
    else:
        domain = ".".join(reversed(namespace.split(".")))
    for remote in remotes:
        if domain is None:
            continue
        try:
            host = (urlsplit(remote.url).hostname or "").lower()
        except ValueError:
            checks.append(
                Check(id="namespace.remote_host", status="warn", summary="A remote URL is malformed.")
            )
            continue
        ok = host == domain or host.endswith("." + domain)
        checks.append(
            Check(
                id="namespace.remote_host",
                status="pass" if ok else "warn",
                summary=(
                    f"Remote host {host} is under namespace domain {domain}."
                    if ok
                    else f"A remote host is outside namespace domain {domain}."
                ),
            )
        )
    return checks
