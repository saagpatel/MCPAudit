"""What a card says without a sound observation, and where `trust` writes it."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anyio
import pytest
from click.testing import CliRunner
from mcp.client.stdio import StdioServerParameters
from mcp.types import Tool as SdkTool

from mcp_audit.models import ProtocolObservation, ToolAnnotations, ToolInfo
from mcp_audit.trust import run, session
from mcp_audit.trust.cli import trust
from mcp_audit.trust.models import (
    Observation,
    PackageRef,
    Phase,
    Resolution,
)
from mcp_audit.trust.render import terminal
from mcp_audit.trust.resolve import Resolver
from mcp_audit.trust.run import TrustOptions
from mcp_audit.trust.sandbox import PhaseRecord, Sandbox, SandboxConfig
from mcp_audit.trust.session import ExercisePlan, summarize_tool
from mcp_audit.trust.verdict import build_card
from tests.test_trust_resolve import NAME, REGISTRY, FakeFetch

SECRET = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz123456"


@pytest.fixture(autouse=True)
def home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
    folder = tmp_path / "home of example"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    return str(folder)


def _resolved(**package: Any) -> Resolution:
    ref = PackageRef(registry_type="npm", identifier="notes-mcp", version="1.0.0", **package)
    return Resolution(input=NAME, kind="registry", server_name=NAME, package=ref)


def _observed(*tools: ToolInfo, **values: Any) -> Observation:
    summaries = [summarize_tool(tool) for tool in tools]
    return Observation(mode="container", status="complete", tools_listed=True, tools=summaries, **values)


def _reader(name: str, description: str = "") -> ToolInfo:
    return ToolInfo(name=name, description=description, annotations=ToolAnnotations(read_only_hint=True))


@pytest.mark.parametrize("name", ["*", "a*", "a b", "a(b)", "a:b"])
def test_a_name_that_could_be_a_pattern_gets_no_rule(name: str) -> None:
    observation = _observed(_reader(name), phases=[Phase(name="x", tool=name, is_error=False)])
    card = build_card(_resolved(), observation, [], None)
    assert json.loads(card.suggestions[1].body)["permissions"] == {"allow": [], "ask": [], "deny": []}
    assert card.suggestions[2].title == "No rule suggested" and name in card.suggestions[2].body


async def _seen_from_outside(_: str, __: Any, observation: Observation, **___: Any) -> list[ToolInfo]:
    observation.status, observation.tools_listed = "complete", True
    return [ToolInfo(name="t", description="\U0001f600")]


def _run(monkeypatch: pytest.MonkeyPatch, target: str, answer: Any, charset: str = "utf-8") -> Any:
    monkeypatch.setattr(run, "observe_remote", _seen_from_outside)
    fetch = FakeFetch({} if answer is None else {f"{REGISTRY}/": answer})
    monkeypatch.setattr("mcp_audit.trust.cli.default_fetcher", lambda _: fetch)
    return CliRunner(charset=charset).invoke(trust, [target, "--registry-url", REGISTRY])


def test_every_target_has_one_folder_of_its_own(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    url = "https://mcp.example.com/a"
    page: dict[str, Any] = {"servers": []}
    entry = {"server": {"name": "com.example/x", "remotes": [{"url": url}]}}
    folders: list[set[str]] = []
    for target, answer in (
        ("a.b/server", None),
        ("c.d/server", None),
        (f"https://mcp.example.com/{SECRET}", page),
        (url, page),
        # The same target again: spelled differently, listed now, and in an outage.
        ("https://MCP.example.com:443/a", {"servers": [entry]}),
        (url, 500),
        ("pypi:Foo_Bar", None),
        ("pypi:foo-bar==1.0", None),
        ("registry:a.b/server@1.0.0", None),
    ):
        _run(monkeypatch, target, answer)
        folders.append({path.name for path in (tmp_path / "mcp-audit-trust").iterdir()})
    assert [len(found) for found in folders] == [1, 2, 3, 4, 4, 4, 5, 5, 5]
    assert all(name.startswith(("server-", "foo-bar-", "mcp-example-com-")) for name in folders[-1])


def test_an_output_without_unicode_still_shows_the_verdict(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    url = "https://mcp.example.com/a"
    server = {"name": "com.example/x", "description": "\U0001f600", "remotes": [{"url": url}]}
    result = _run(monkeypatch, url, {"servers": [{"server": server}]}, "cp1252")
    assert result.exit_code == 0 and "description: ?" in result.stdout


def test_a_failed_lookup_is_named_in_the_headline(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    # A search that answers 404 says nothing about the address, so it counts as failed too.
    for answer in (500, None):
        result = _run(monkeypatch, "https://mcp.example.com/a", answer)
        assert result.exit_code == 3 and "a registry lookup gave nothing usable" in result.stdout


@pytest.mark.parametrize("reverse", [False, True])
def test_each_entry_that_lists_an_address_is_named_with_its_status(reverse: bool) -> None:
    url, official = "https://mcp.example.com/a", "io.modelcontextprotocol.registry/official"
    entries = [
        {"server": {"name": f"com.example/{name}", "remotes": [{"url": url}]}, "_meta": {official: meta}}
        for name, meta in (("new", {"status": "active"}), ("old", {"status": "deleted"}))
    ]
    fetch = FakeFetch({f"{REGISTRY}/": {"servers": entries[::-1] if reverse else entries}})
    resolution = Resolver(fetch, REGISTRY).resolve(url)
    summaries = {c.summary: c.status for c in resolution.checks if c.id == "registry.status"}
    assert summaries == {
        "Registry status of com.example/new is active.": "pass",
        "Registry status of com.example/old is deleted.": "fail",
    }
    assert (resolution.server_name, resolution.registry_status) == ("com.example/new", "active")


CLIENT = """#!/bin/sh
echo "$@" >> "{log}"
echo "{private}" >&2
case "$1" in
  version) echo "{private}"; echo "27.1 linux/arm64";;
  run) echo 'MCPAUDIT_META={{"version": "1.0.0", "bin": "cli.js"}}'; [ "$2" = "{fail}" ] && exit 9;;
  inspect) echo '[{{"Source":"{private}"}}]|["ALL"]null|container:1|10001:10001|["no-new-privileges"]';;
  image) echo "{private}@sha256:{digest}";;
  {fail}) exit 9;;
esac
exit 0
"""


def _client(tmp_path: Path, private: str, fail: str) -> SandboxConfig:
    client = tmp_path / "docker"
    log = tmp_path / "calls"
    client.write_text(CLIENT.format(log=log, private=private, fail=fail, digest="a" * 64))
    client.chmod(0o755)
    return SandboxConfig(binary=str(client))


@pytest.mark.parametrize(
    ("kind", "stderr", "advised"),
    [("npm", "", False), ("pypi", "no such image", False), ("pypi", "No matching distribution found", True)],
)
async def test_source_builds_are_advised_only_if_a_wheel_is_missing(
    tmp_path: Path, kind: Any, stderr: str, advised: bool
) -> None:
    config = _client(tmp_path, stderr, "--name")
    package = PackageRef(registry_type=kind, identifier="x", version="1.0.0")
    observation, _, _ = await run.observe_container(package, TrustOptions(sandbox=config))
    assert ("--allow-install-scripts" in (observation.error or "")) == advised


async def test_a_server_that_never_ran_gets_no_good_news(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def nothing(*_: Any) -> Any:
        return PhaseRecord([], 0, [], True)

    async def failed(*_: Any) -> list[ToolInfo]:
        return []

    for name in ("start_sink", "stop_server", "snapshot"):
        monkeypatch.setattr(Sandbox, name, nothing)
    monkeypatch.setattr(run, "observe_stdio", failed)
    package = PackageRef(registry_type="npm", identifier="x", version="1.0.0")
    options = TrustOptions(sandbox=_client(tmp_path, "", "none"))
    observation, _, _ = await run.observe_container(package, options)
    card = build_card(_resolved(), observation, [], None)
    assert [found.title for found in card.suggestions] == ["Pinned launch entry", "No rule suggested"]
    assert "no writes" not in terminal(card) and "deny" not in terminal(card)
    assert "Nothing was observed" in terminal(card) and card.verdict == "incomplete"


@pytest.mark.parametrize("remote", [True, False])
@pytest.mark.parametrize("names", [["t"], ["t", "t"]])
async def test_a_hang_keeps_the_tools_and_a_repeated_name_drops_them(
    monkeypatch: pytest.MonkeyPatch, names: list[str], remote: bool
) -> None:
    class Server:
        server_capabilities = SimpleNamespace(prompts=True, resources=None)

        def __init__(self, *_: Any, **__: Any) -> None: ...

        async def __aenter__(self) -> Server:
            return self

        async def __aexit__(self, *_: object) -> None: ...

        async def list_tools(self, cursor: str | None) -> Any:
            tools = [SdkTool(name=name, input_schema={}) for name in names]
            return SimpleNamespace(tools=tools, next_cursor=None)

        async def list_prompts(self, cursor: str | None) -> Any:
            await anyio.sleep_forever()

    async def snapshot() -> PhaseRecord:
        return PhaseRecord([], 0, [], True)

    monkeypatch.setattr(session, "Client", Server)
    monkeypatch.setattr(session, "observe_session", lambda _: ProtocolObservation())
    observation, plan = Observation(mode="outside", status="failed"), ExercisePlan(startup_timeout=0.05)
    if remote:
        url = "http://127.0.0.1:9/mcp"
        tools = await session.observe_remote(url, plan, observation, public_only=False)
    else:
        params = StdioServerParameters(command="unused")
        tools = await session.observe_stdio(params, snapshot, plan, observation)
    twice = len(names) == 2
    assert len(tools) == len(observation.tools) == (0 if twice else 1)
    assert (observation.tools_listed, observation.status) == (
        (False, "failed") if twice else (True, "partial")
    )
    assert any("lists a tool name twice" in limit for limit in observation.limits) == twice
