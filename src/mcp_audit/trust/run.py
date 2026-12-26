"""Orchestrate one Trust Before Connect run: resolve, observe, judge."""

from __future__ import annotations

import ipaddress
import socket
from contextlib import suppress
from dataclasses import dataclass, field
from functools import partial
from urllib.parse import urlsplit

import anyio

from mcp_audit.models import ToolInfo
from mcp_audit.trust.models import Check, Observation, PackageRef, Phase, Resolution, TrustPin, VerdictCard
from mcp_audit.trust.resolve import SYNTHETIC_VALUE, Resolver
from mcp_audit.trust.sandbox import PROXY_NAMES, Sandbox, SandboxConfig, SandboxError, Unrecorded
from mcp_audit.trust.session import NOT_PUBLIC, ExercisePlan, observe_remote, observe_stdio
from mcp_audit.trust.verdict import build_card, build_pin, compare_pin

ENDING_SECONDS = 2.0  # How long a failed session waits for the server to have ended.
SINKHOLE_POLICY = (
    "sinkhole: DNS is answered with placeholder addresses, and {ipv4}TCP connections and UDP "
    "datagrams go to a recorder inside the sandbox{ipv6}; nothing leaves it"
)
CONTAINER_LIMITS = (
    "File reads are not recorded; writes are measured against the freshly installed image.",
    "Writes to tmpfs mounts such as /dev/shm are not visible.",
    "The card names what was recorded. Other protocols than TCP and UDP, such as ICMP, are not seen.",
    "Only tools declared read-only (or named with --safe-tool) are called, with synthetic inputs; "
    "every other tool's behaviour is unobserved.",
    "Effects are attributed to the phase in which they appeared; background activity can land in a "
    "neighbouring phase.",
    "At most one short session is observed; delayed or conditional behaviour may not have triggered.",
    "Rewrites of files already changed in an earlier phase are detected by size and modification time "
    "while the server runs; a rewrite that keeps both, or one during shutdown, is not seen.",
    "Non-DNS UDP is counted without its destination.",
)
REMOTE_LIMITS = (
    "Remote server: observed from outside only. Its file writes and outbound connections happen on "
    "infrastructure MCPAudit cannot see.",
    "Remote tools were listed but never called.",
    "A remote URL taken from registry metadata is contacted only through connections vetted to public "
    "addresses at connect time.",
)


@dataclass(frozen=True)
class TrustOptions:
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    plan: ExercisePlan = field(default_factory=ExercisePlan)
    previous_pin: TrustPin | None = None


@dataclass
class TrustResult:
    card: VerdictCard
    pin: TrustPin | None


def synthetic_env(package: PackageRef) -> dict[str, str]:
    """Required variables get inert placeholders; optional ones stay unset so defaults apply.

    Proxy variables stay empty in every container, also when a package declares them.
    """
    return {
        var.name: f"{SYNTHETIC_VALUE}-not-a-secret" if var.secret else SYNTHETIC_VALUE
        for var in package.env
        if var.required and var.name not in PROXY_NAMES
    }


async def observe_container(
    package: PackageRef, options: TrustOptions, checks: list[Check] | None = None
) -> tuple[Observation, list[ToolInfo], list[str] | None]:
    observation = Observation(mode="container", status="failed")
    env = synthetic_env(package)
    observation.synthetic_env = sorted(env)
    if proxies := sorted(var.name for var in package.env if var.required and var.name in PROXY_NAMES):
        observation.limits.append(f"Required proxy variables were left empty: {', '.join(proxies)}.")
    tools: list[ToolInfo] = []
    command: list[str] | None = None
    install = (
        "Install ran in a separate container with unrestricted network access (to fetch the package), "
        "with install scripts and source builds "
        + ("enabled." if options.sandbox.allow_install_scripts else "disabled.")
    )
    if package.registry_type == "local":
        source = "with source builds enabled" if options.sandbox.allow_install_scripts else "from wheels only"
        install = (
            "Local folder: its dependencies were installed in a separate container with unrestricted network "
            f"access, {source}. The filtered copy of the project goes in only after that and is never "
            "mounted. The project itself is not built, and its lock file is not used."
        )
    async with Sandbox(options.sandbox, partial(observation.proof.__setitem__, "clean-up")) as sandbox:
        observation.runtime = sandbox.runtime
        try:
            prepared = await sandbox.prepare(package)
            command = prepared.command
            if prepared.version and prepared.version != package.version:
                # Every output names the version that was actually observed.
                if checks is not None and package.version is not None:
                    checks.append(
                        Check(
                            id="package.version",
                            status="warn",
                            summary=f"Declared version {package.version} installed as {prepared.version}; "
                            "outputs use the installed version.",
                        )
                    )
                package.version = prepared.version
            observation.image = prepared.base_image + (
                f" ({prepared.base_digest})" if prepared.base_digest else ""
            )
            await sandbox.start_sink()
            only = {"ipv4": "", "ipv6": ""}
            if not sandbox.ipv6:
                only = {"ipv4": "IPv4 ", "ipv6": ", and IPv6 is blocked without a record"}
            observation.network_policy = SINKHOLE_POLICY.format(**only)
        except SandboxError as exc:
            observation.error = str(exc)
            if sandbox.install_ran:
                observation.limits.insert(0, install)
            return observation, tools, command

        async def attest() -> None:
            observation.sandbox, observation.proof["isolation"] = await sandbox.attest()
            if sandbox.stopped_early:
                observation.proof["running"] = ""  # That it was stopped is said there.
                raise SandboxError("The isolation of the server was not confirmed.")

        async def before_end() -> None:
            observation.proof["running"] = await sandbox.ended()

        async def on_failure() -> None:
            # Its output can close a moment before it ends. Still running confirms nothing here.
            with anyio.move_on_after(ENDING_SECONDS, shield=True), suppress(SandboxError):
                while not (ended := await sandbox.ended()):
                    await anyio.sleep(0.2)
                observation.proof["running"] = ended

        params = sandbox.server_parameters(prepared, package.arguments, env)
        tools = await observe_stdio(
            params, sandbox.snapshot, options.plan, observation, attest, before_end, on_failure
        )
        observation.limits[:0] = [install, *prepared.notes, *CONTAINER_LIMITS]
        # Each step on its own: what one can't read must not drop what the others see.
        trouble = [observation.proof.get("recording", "")]
        # If the session broke off or the server ended before it, nobody can say what the shutdown did.
        rest = "the rest of the run"
        whole = observation.status == "complete" and observation.proof.get("running") == ""
        name = "shutdown" if whole else rest
        try:
            await sandbox.stop_server()
        except SandboxError as exc:
            trouble.append(f"Shutdown was not recorded: {exc}")
            name = rest
        last = Phase(name=name)
        observation.phases.append(last)
        try:
            (await sandbox.snapshot()).fill(last)
        except Unrecorded as exc:
            exc.record.fill(last)
        except SandboxError as exc:
            trouble.append(f"Shutdown was not recorded: {exc}")
        gap, late = await sandbox.recorder_gap()
        trouble.append(gap)
        if late:  # They can be older than the shutdown.
            observation.phases.append(Phase(name=rest, network=late, rewrites_checked=True))
        observation.proof["recording"] = " ".join(filter(None, trouble))
        if not sandbox.ipv6:
            observation.limits.append("IPv6 attempts were blocked but not recorded.")
    return observation, tools, command


def remote_refusal(url: str, user_supplied: bool) -> str | None:
    """Refuse templated URLs, and registry-supplied URLs that resolve to non-public addresses.

    A URL you pass yourself is your explicit choice (loopback included). One that
    comes from registry metadata is not, so it must resolve only to public addresses.
    """
    if "{" in url or "}" in url:
        return "The remote URL is a template; fill in its variables and pass the URL directly."
    if user_supplied:
        return None
    host = urlsplit(url).hostname or ""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        return "The remote host did not resolve."
    addresses = {ipaddress.ip_address(str(info[4][0]).split("%", 1)[0]) for info in infos}
    if not addresses or any(not address.is_global for address in addresses):
        return NOT_PUBLIC
    return None


async def run_trust(target: str, resolver: Resolver, options: TrustOptions) -> TrustResult:
    resolution: Resolution = await anyio.to_thread.run_sync(resolver.resolve, target)
    package = resolution.package
    tools: list[ToolInfo] = []
    command: list[str] | None = None
    if (
        package is not None
        and package.registry_type in {"npm", "pypi", "local"}
        and package.transport in {None, "stdio"}
    ):
        observation, tools, command = await observe_container(package, options, resolution.checks)
    elif resolution.remote is not None:
        observation = Observation(mode="outside", status="failed", limits=list(REMOTE_LIMITS))
        refusal = await anyio.to_thread.run_sync(
            remote_refusal, resolution.remote.url, resolution.kind == "url"
        )
        if refusal is None:
            tools = await observe_remote(
                resolution.remote.url, options.plan, observation, public_only=resolution.kind != "url"
            )
        else:
            observation.status, observation.error, observation.refused = "skipped", refusal, True
    else:
        reason = (
            f"{package.registry_type} package with {package.transport} transport "
            "is not run in this milestone."
            if package is not None
            else "Nothing runnable was resolved."
        )
        observation = Observation(mode="none", status="skipped", error=reason)
    # An empty listing still pins: a server that drops every tool is drift too.
    sound = observation.tools_listed and not observation.refused
    pin = build_pin(resolution, observation, tools) if sound else None
    drift = compare_pin(options.previous_pin, pin) if options.previous_pin and pin else []
    if options.previous_pin and pin and not drift:
        same = "The tools are the same as in the pin passed with --pin, in every field that the server lists."
        resolution.checks.append(Check(id="pin.same", status="pass", summary=same))
    card = build_card(resolution, observation, drift, command)
    card.pin_surface_sha256 = pin.surface_sha256 if pin else None
    return TrustResult(card=card, pin=pin)
