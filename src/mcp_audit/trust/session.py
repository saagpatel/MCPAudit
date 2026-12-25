"""Speak MCP to the server under review, list its surface, and exercise read-only-safe tools.

The SDK client negotiates the current protocol (2026-07-28) and falls back to
the 2025-11-25 handshake when a server does not support discovery. Calls use
synthetic inputs only; tool results are never resolved, stored, or forwarded.
"""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from functools import partial
from typing import Any, cast

import anyio
from mcp import Client, MCPError
from mcp.client.stdio import StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from mcp.types import CONNECTION_CLOSED, METHOD_NOT_FOUND, Implementation, ListToolsResult
from mcp.types import Tool as SdkTool

from mcp_audit import __version__
from mcp_audit.analyzer import PermissionAnalyzer
from mcp_audit.http_transport import BoundedHttpClient, create_mcp_http_client
from mcp_audit.injection import InjectionDetector
from mcp_audit.models import PermissionCategory, ProtocolObservation, ToolInfo
from mcp_audit.protocol import ProtocolCapture, observe_session, observe_transport
from mcp_audit.stdio_transport import bounded_stdio_client
from mcp_audit.trust.models import Observation, Phase, ToolSummary
from mcp_audit.trust.public_http import PublicOnlyTransport
from mcp_audit.trust.sandbox import PhaseRecord, SandboxError, Unrecorded
from mcp_audit.trust.shown import shown, shown_name
from mcp_audit.trust.verdict import _digest as text_digest
from mcp_audit.trust.verdict import _schema_hash as schema_digest

CLIENT_INFO = Implementation(name="mcp-audit-trust", version=__version__)
SYNTHETIC_TEXT = "mcpaudit-synthetic"
MAX_PAGES = 20
MAX_DESCRIPTION = 600
_FORBIDDEN = {
    PermissionCategory.DESTRUCTIVE,
    PermissionCategory.FILE_WRITE,
    PermissionCategory.SHELL_EXEC,
    PermissionCategory.EXFILTRATION,
}
NOT_PUBLIC = (
    "The registry-supplied remote host resolves to a non-public address; "
    "not connecting. Pass the URL directly to connect anyway."
)
_COMBINATORS = ("$ref", "allOf", "anyOf", "oneOf", "not", "if")

Snapshot = Callable[[], Awaitable["PhaseRecord"]]


class UnsoundList(Exception):
    """A list of tools with one name twice, or one that changed: no call, rule or pin can rest on it."""


class _Unsynthesizable(Exception):
    pass


@dataclass(frozen=True)
class ExercisePlan:
    max_calls: int = 10
    call_timeout: float = 20.0
    startup_timeout: float = 90.0
    settle_seconds: float = 0.75
    safe_tools: frozenset[str] = field(default_factory=frozenset)


class ListedTool(ToolInfo):
    execution: dict[str, object] | None = None


def convert_tool(tool: SdkTool) -> ToolInfo:
    """With every field that the SDK reads, so that a pin can compare them all."""
    return ListedTool.model_validate(tool.model_dump(mode="json"))


def summarize_tool(tool: ToolInfo) -> ToolSummary:
    inferred = sorted({f.category.value for f in PermissionAnalyzer().analyze_tool_keywords(tool)})
    injection = sorted({f.pattern_name for f in InjectionDetector().scan_tool(tool)})
    name = shown_name("tool", tool.name)
    # A text beside a hidden name can repeat it in another form.
    description = shown(tool.description or "")[:MAX_DESCRIPTION] if name == tool.name else ""
    hints = tool.annotations
    return ToolSummary(
        name=name,
        description=description or None,
        read_only_hint=hints.read_only_hint if hints else None,
        destructive_hint=hints.destructive_hint if hints else None,
        open_world_hint=hints.open_world_hint if hints else None,
        inferred=inferred,
        injection=injection,
        description_sha256=text_digest(tool.description or ""),
        input_schema_sha256=schema_digest(tool.input_schema or {}),
    )


def skip_reason(tool: ToolInfo, summary: ToolSummary, explicitly_safe: bool) -> str | None:
    """Why a tool is not exercised, or None when it is read-only-safe."""
    if summary.destructive_hint is True:
        return "declares destructiveHint"
    if not explicitly_safe and summary.read_only_hint is not True:
        return "not declared read-only (readOnlyHint)"
    # The veto keeps every side-effect keyword, as the connected canary does.
    strict = PermissionAnalyzer().analyze_tool_keywords(tool, contextual=False)
    vetoes = sorted({f.category.value for f in strict if f.category in _FORBIDDEN})
    if vetoes:
        return "description suggests " + ", ".join(vetoes)
    if summary.injection:
        return "tool text matched injection patterns"
    try:
        synthesize_arguments(tool.input_schema)
    except _Unsynthesizable as exc:
        return f"input schema not suitable for synthetic inputs ({exc})"
    return None


def synthesize_arguments(schema: dict[str, object] | None) -> dict[str, Any]:
    """Fill only required fields with inert synthetic values."""
    if not isinstance(schema, dict) or schema.get("type", "object") != "object":
        raise _Unsynthesizable("not an object schema")
    value = _synth(schema, "", 0)
    return cast(dict[str, Any], value)


def _synth(schema: object, name: str, depth: int) -> Any:
    if depth > 4:
        raise _Unsynthesizable("schema nests too deeply")
    if not isinstance(schema, dict):
        return SYNTHETIC_TEXT
    if any(key in schema for key in _COMBINATORS):
        raise _Unsynthesizable("schema uses combinators or references")
    if "const" in schema:
        return schema["const"]
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]
    if "default" in schema:
        return schema["default"]
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), "null")
    if kind == "object" or (kind is None and "properties" in schema):
        properties = schema.get("properties")
        props = cast(dict[str, object], properties) if isinstance(properties, dict) else {}
        required = schema.get("required", [])
        if not isinstance(required, list):
            raise _Unsynthesizable("required is not a list")
        return {str(key): _synth(props.get(str(key), {}), str(key), depth + 1) for key in required}
    if kind == "array":
        minimum = schema.get("minItems", 0)
        count = minimum if isinstance(minimum, int) and 0 <= minimum <= 3 else 0
        return [_synth(schema.get("items", {}), name, depth + 1) for _ in range(count)]
    if kind in {"integer", "number"}:
        low = schema.get("minimum", schema.get("exclusiveMinimum"))
        value: float = low + (1 if "exclusiveMinimum" in schema else 0) if isinstance(low, int | float) else 1
        high = schema.get("maximum")
        if isinstance(high, int | float) and value > high:
            value = high
        return int(value) if kind == "integer" else value
    if kind == "boolean":
        return False
    if kind == "null":
        return None
    return _synth_string(schema, name)


def _synth_string(schema: dict[str, object], name: str) -> str:
    fmt = schema.get("format")
    lowered = name.lower()
    if fmt in {"uri", "url"} or lowered in {"url", "uri"} or lowered.endswith("_url"):
        text = "https://example.invalid/mcpaudit-synthetic"
    elif fmt == "email":
        text = "synthetic@example.invalid"
    elif fmt == "date":
        text = "2026-01-01"
    elif fmt == "date-time":
        text = "2026-01-01T00:00:00Z"
    elif fmt == "uuid":
        text = "00000000-0000-4000-8000-000000000000"
    elif lowered in {"path", "file", "filepath", "file_path", "filename", "dir", "directory"}:
        text = "/scratch/mcpaudit-synthetic.txt"
    else:
        text = SYNTHETIC_TEXT
    minimum = schema.get("minLength")
    if isinstance(minimum, int) and len(text) < minimum <= 256:
        text = text + "x" * (minimum - len(text))
    maximum = schema.get("maxLength")
    if isinstance(maximum, int) and 0 < maximum < len(text):
        text = text[:maximum]
    return text


async def _list_all(
    fetch: Callable[..., Awaitable[Any]], attr: str, arrived: Callable[[list[Any]], None] = lambda _: None
) -> list[Any]:
    items: list[Any] = []
    cursor: str | None = None
    for _ in range(MAX_PAGES):
        page = await fetch(cursor=cursor)
        items.extend(getattr(page, attr))
        arrived(getattr(page, attr))
        cursor = page.next_cursor
        if not cursor:
            return items
    raise RuntimeError(f"{attr} listing exceeded {MAX_PAGES} pages")


async def _tools(client: Client, **asked: Any) -> ListToolsResult:
    """One page of tools. A server that declares no tools and doesn't know the question has none."""
    try:
        return await client.list_tools(**asked)
    except MCPError as exc:
        # The SDK's text for an HTTP 404, which can also mean that nothing answers there any more.
        gone = exc.message == "Not Found"
        if client.server_capabilities.tools is None and exc.code == METHOD_NOT_FOUND and not gone:
            return ListToolsResult(tools=[])
        raise


def _whole(tool: ToolInfo) -> str:
    """A definition as text, because Python takes true and 1 for the same."""
    return json.dumps(tool.model_dump(mode="json"), sort_keys=True)


async def _listed(
    client: Client, observation: Observation, earlier: list[ToolInfo], **asked: Any
) -> list[ToolInfo]:
    """The whole list of tools. Evidence at once: calls, rules and pins wait until the list is sound."""
    known = {_whole(tool) for tool in earlier}
    listed: list[ToolInfo] = []

    def arrived(page: list[Any]) -> None:
        infos = [convert_tool(tool) for tool in page]
        listed.extend(infos)
        observation.tools.extend(summarize_tool(info) for info in infos if _whole(info) not in known)

    await _list_all(partial(_tools, client, **asked), "tools", arrived)
    if len({tool.name for tool in listed}) < len(listed):
        observation.limits.append("The server lists a tool name twice, so no tool was called.")
        raise UnsoundList
    return listed


def _as_text(tools: list[SdkTool]) -> str:
    """Whole definitions as JSON, because Python takes true and 1 for the same."""
    ordered = sorted(tools, key=lambda tool: tool.name)
    return json.dumps([tool.model_dump(mode="json", by_alias=True) for tool in ordered], sort_keys=True)


async def _inspect(client: Client, observation: Observation, tools: list[ToolInfo]) -> None:
    """Fill the caller's list, so that a failure after the listing doesn't lose the tools."""
    session = observe_session(client)
    observation.protocol_version = session.negotiated_version
    observation.protocol_era = session.era
    observation.server_info = session.server_info
    listed = await _listed(client, observation, [])
    tools.extend(listed)
    observation.tools_listed = True
    capabilities = client.server_capabilities
    if capabilities.prompts is not None:
        try:
            prompts = await _list_all(client.list_prompts, "prompts")
            observation.prompts = sorted(shown_name("prompt", p.name) for p in prompts)
        except Exception as exc:  # noqa: BLE001 - a failed optional listing is recorded, not fatal
            observation.status = "partial"
            observation.limits.append(f"Prompt listing failed ({type(exc).__name__}).")
    if capabilities.resources is not None:
        try:
            observation.resources = len(await _list_all(client.list_resources, "resources"))
        except Exception as exc:  # noqa: BLE001 - recorded as a coverage gap
            observation.status = "partial"
            observation.limits.append(f"Resource listing failed ({type(exc).__name__}).")


async def _record(observation: Observation, phase: Phase, snapshot: Snapshot, settle: float) -> None:
    await anyio.sleep(settle)
    try:
        record = await snapshot()
    except Unrecorded as exc:
        exc.record.fill(phase)
        observation.phases.append(phase)
        raise
    record.fill(phase)
    observation.phases.append(phase)


@asynccontextmanager
async def _checked(
    transport: AbstractAsyncContextManager[Any],
    after_start: Callable[[], Awaitable[None]] | None,
    on_failure: Callable[[], Awaitable[None]] | None,
) -> AsyncIterator[Any]:
    """The started server's transport, once after_start is through; the handshake comes later.

    on_failure runs before the transport closes, because closing it also ends the server.
    """
    async with transport as streams:
        if after_start is not None:
            await after_start()
        try:
            yield streams
        except BaseException:
            if on_failure is not None:
                await on_failure()
            raise


async def observe_stdio(
    params: StdioServerParameters,
    snapshot: Snapshot,
    plan: ExercisePlan,
    observation: Observation,
    after_start: Callable[[], Awaitable[None]] | None = None,
    before_end: Callable[[], Awaitable[None]] | None = None,
    on_failure: Callable[[], Awaitable[None]] | None = None,
) -> list[ToolInfo]:
    """Run one session: startup, listing, read-only-safe calls. Phases attribute effects in time."""
    capture = ProtocolCapture(ProtocolObservation())
    tools: list[ToolInfo] = []
    # The server's own error output is never shown, so it isn't kept either.
    with open(os.devnull, "w", encoding="utf-8") as errlog:
        budget = plan.startup_timeout + plan.max_calls * (plan.call_timeout + plan.settle_seconds + 5) + 30
        try:
            with anyio.fail_after(budget):
                transport = _checked(bounded_stdio_client(params, errlog=errlog), after_start, on_failure)
                async with Client(observe_transport(transport, capture), client_info=CLIENT_INFO) as client:
                    with anyio.fail_after(plan.startup_timeout):
                        await _inspect(client, observation, tools)
                    await _record(observation, Phase(name="startup"), snapshot, plan.settle_seconds)
                    await _exercise(client, tools, plan, observation, snapshot)
                    if before_end is not None:
                        await before_end()
            observation.status = "partial" if observation.status == "partial" else "complete"
        except Exception as exc:  # noqa: BLE001 - every failure becomes card evidence
            observation.status = "partial" if observation.tools_listed else "failed"
            observation.error = f"Session failed ({_kinds(exc)})."
            if not observation.phases:
                try:
                    await _record(observation, Phase(name="startup", error=observation.error), snapshot, 0)
                except Unrecorded:
                    pass  # The gaps are on the phase.
                except Exception as record_error:  # noqa: BLE001 - the session error already explains it
                    known = isinstance(record_error, SandboxError)
                    reason = str(record_error) if known else type(record_error).__name__
                    observation.proof["recording"] = f"Startup effects could not be recorded ({reason})."
    return tools


async def _exercise(
    client: Client, tools: list[ToolInfo], plan: ExercisePlan, observation: Observation, snapshot: Snapshot
) -> None:
    calls = 0
    for tool, summary in zip(tools, observation.tools, strict=True):
        summary.skip_reason = skip_reason(tool, summary, tool.name in plan.safe_tools)
        if summary.skip_reason is not None:
            continue
        if calls >= plan.max_calls:
            summary.skip_reason = f"call budget ({plan.max_calls}) reached"
            continue
        calls += 1
        arguments = synthesize_arguments(tool.input_schema)
        phase = Phase(name=f"tool:{summary.name}", tool=summary.name)
        try:
            with anyio.fail_after(plan.call_timeout):
                result = await client.call_tool(tool.name, arguments)
            phase.is_error = bool(result.is_error)
            summary.exercised = not phase.is_error
        except TimeoutError:
            phase.error = f"no response within {plan.call_timeout:.0f}s"
        except MCPError as exc:
            # Servers use this code for errors of their own, too; the SDK always sends this text.
            if exc.code == CONNECTION_CLOSED and exc.message == "Connection closed":
                phase.error = "connection closed"
            else:
                phase.is_error = True  # An error is an answer, too.
        except Exception as exc:  # noqa: BLE001 - recorded on the phase
            phase.error = type(exc).__name__
        if not summary.exercised:
            summary.skip_reason = (
                f"called, but it {'returned an error' if phase.is_error else 'did not answer'}"
            )
        await _record(observation, phase, snapshot, plan.settle_seconds)


def _leaves(exc: BaseException) -> list[BaseException]:
    if isinstance(exc, BaseExceptionGroup):
        return [leaf for child in exc.exceptions for leaf in _leaves(child)]
    return [exc]


def _status_code(exc: BaseException) -> object:
    response = getattr(exc, "response", None)
    return getattr(response, "status_code", None)


def _kinds(exc: BaseException) -> str:
    """The kinds of the errors, never their text: that can repeat what the server sent."""
    return ", ".join(dict.fromkeys(type(e).__name__ for e in _leaves(exc)))


async def observe_remote(
    url: str, plan: ExercisePlan, observation: Observation, *, public_only: bool = True
) -> list[ToolInfo]:
    """List a remote server's surface over Streamable HTTP. Remote tools are never called.

    With public_only, every connection is vetted at connect time (see public_http).
    """
    capture = ProtocolCapture(ProtocolObservation())
    tools: list[ToolInfo] = []
    transport: PublicOnlyTransport | None = None
    try:
        transport = PublicOnlyTransport() if public_only else None
        with anyio.fail_after(plan.startup_timeout):
            async with (
                (
                    BoundedHttpClient(transport=transport)
                    if transport is not None
                    else create_mcp_http_client()
                ) as http_client,
                Client(
                    observe_transport(streamable_http_client(url, http_client=http_client), capture),
                    client_info=CLIENT_INFO,
                ) as client,
            ):
                await _inspect(client, observation, tools)
                last = await _listed(client, observation, tools, cache_mode="bypass")
                if set(map(_whole, last)) != set(map(_whole, tools)):
                    observation.proof["running"] = "The list of tools changed during the run."
                    raise UnsoundList
                observation.proof["running"] = ""  # The session was still open at the end.
        observation.status = "partial" if observation.status == "partial" else "complete"
    except Exception as exc:  # noqa: BLE001 - recorded on the card
        leaves = _leaves(exc)
        if any(isinstance(leaf, UnsoundList) for leaf in leaves):
            observation.tools_listed = False
            tools.clear()
        codes = sorted({str(code) for e in leaves if isinstance(code := _status_code(e), int)})
        observation.status = "partial" if observation.tools_listed else "failed"
        observation.error = (
            f"The remote answered HTTP {', '.join(codes)}; its surface could not be listed without "
            "credentials or payment."
            if codes and all(code in {"401", "402", "403"} for code in codes)
            else f"Could not list the remote surface ({_kinds(exc)}"
            + (f", HTTP {', '.join(codes)}" if codes else "")
            + ")."
        )
    for summary in observation.tools:
        summary.skip_reason = "remote server: tools are not called from outside"
    if transport is not None and transport.backend.refused:
        # Also when an earlier connection was allowed. The tools seen by then stay as evidence.
        observation.status = "partial" if observation.tools_listed else "skipped"
        observation.error, observation.refused = NOT_PUBLIC, True
    return tools
