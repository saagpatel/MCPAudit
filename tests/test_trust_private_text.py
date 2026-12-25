"""No credential and no home path from outside reaches a card, a pin, an error or a log of `trust`."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from mcp_audit.models import ToolAnnotations, ToolInfo
from mcp_audit.trust import run, session
from mcp_audit.trust.cli import trust
from mcp_audit.trust.models import (
    EnvVar,
    FileChange,
    Mismatch,
    Observation,
    PackageRef,
    Phase,
    Resolution,
    TrustPin,
    VerdictCard,
)
from mcp_audit.trust.render import html, terminal
from mcp_audit.trust.resolve import LAUNCH_PLACEHOLDER, SYNTHETIC_VALUE, Resolver
from mcp_audit.trust.run import TrustOptions, TrustResult, run_trust
from mcp_audit.trust.sandbox import RuntimeUnavailable, Sandbox, SandboxConfig
from mcp_audit.trust.session import ExercisePlan, summarize_tool
from mcp_audit.trust.shown import HIDDEN_ARGUMENTS, shown, shown_name, without_logs
from mcp_audit.trust.verdict import build_card, build_pin, compare_pin
from tests.test_trust_resolve import NAME, REGISTRY, FakeFetch, registry_routes, server_json

SECRET = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz123456"
OTHER = "sk-proj-" + "z9y8x7w6v5u4t3s2r1q0" * 2
BEARER = "Bearer abcdefghijklmnop"


@pytest.fixture(autouse=True)
def home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
    folder = tmp_path / "home of example"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    return str(folder)


def _all(card: VerdictCard) -> str:
    return card.model_dump_json() + html(card) + terminal(card)


def _resolved(**package: Any) -> Resolution:
    ref = PackageRef(registry_type="npm", identifier="notes-mcp", version="1.0.0", **package)
    return Resolution(input=NAME, kind="registry", server_name=NAME, package=ref)


def _observed(*tools: ToolInfo, **values: Any) -> Observation:
    summaries = [summarize_tool(tool) for tool in tools]
    return Observation(mode="container", status="complete", tools_listed=True, tools=summaries, **values)


def test_a_private_command_name_is_not_suggested() -> None:
    resolution = _resolved()
    assert resolution.package is not None
    resolution.package.registry_type = "pypi"
    card = build_card(resolution, _observed(), [], [f"/srv/venv/bin/{SECRET}"])
    assert "<hidden command " in card.suggestions[0].body and SECRET not in _all(card)


def _pin(resolution: Resolution, *names: str) -> TrustPin:
    return build_pin(resolution, _observed(), [ToolInfo(name=name) for name in names])


def _reader(name: str, description: str = "") -> ToolInfo:
    return ToolInfo(name=name, description=description, annotations=ToolAnnotations(read_only_hint=True))


def test_the_home_path_is_hidden_in_every_spelling(home: str) -> None:
    encoded = home.replace(" ", "%20")
    for spelling in (home, home.upper(), encoded, encoded.replace("/", "%2F")):
        assert shown(f"in {spelling}/x") == "in ~/x"
    # A color inside the path must not keep it from being found.
    assert shown(f"{home[:-3]}\x1b[31m{home[-3:]}\x1b[0m/config") == "~/config"
    assert shown(home + "2/x") == home + "2/x"


def test_no_field_of_a_card_or_a_pin_shows_private_text(home: str) -> None:
    private = f"{home}/x {SECRET}"
    resolution = _resolved(env=[EnvVar(name=f"A_{SECRET}", required=True)], runtime_hint=private)
    for field in ("input", "server_name", "server_version", "title", "description", "repository_url"):
        setattr(resolution, field, private)
    change = FileChange(path=f"/srv{home}/{SECRET}", change="added", in_home=False)
    observation = _observed(
        ToolInfo(name="t", description=private),
        phases=[Phase(name="startup", error=private, file_changes=[change])],
        error=private,
        server_info={"name": private},
        prompts=[private],
        limits=[private],
    )
    drift = [Mismatch(severity="low", rule="TBC-DRIFT", tool=private, summary=private)]
    card = build_card(resolution, observation, drift, None)
    pin = build_pin(resolution, observation, [ToolInfo(name=private, description=private)])
    for text in (_all(card), pin.model_dump_json()):
        assert SECRET not in text and home not in text


async def test_an_ordinary_card_keeps_every_value(monkeypatch: pytest.MonkeyPatch) -> None:
    async def container(*_: Any) -> tuple[Observation, list[ToolInfo], None]:
        return _observed(_reader("list_notes", "Lists notes.")), [], None

    monkeypatch.setattr(run, "observe_container", container)
    resolver = Resolver(FakeFetch(registry_routes(server_json())), REGISTRY)
    card = (await run_trust(NAME, resolver, TrustOptions())).card
    assert card.target == resolver.resolve(NAME)
    assert "<redacted>" not in _all(card) and "<hidden" not in _all(card)


@pytest.mark.parametrize("field", ["scripts", "project_urls"])
@pytest.mark.parametrize("target", ["npm:x", "pypi:x"])
async def test_a_refusal_repeats_no_key_from_outside(target: str, field: str) -> None:
    # Not in a form that the credential check knows, so only the refusal itself can leave it out.
    answer = {"name": "x", "version": "1.0.0", field: {"correcthorse": 7}}
    routes = {"https://registry.npmjs.org/x/": answer, "https://pypi.org/pypi/x/json": {"info": answer}}
    card = (await run_trust(target, Resolver(FakeFetch(routes), REGISTRY), TrustOptions())).card
    assert card.verdict == "incomplete" and f"({field}: " in card.target.checks[-1].summary
    assert "correcthorse" not in _all(card)


def test_one_private_argument_hides_all_but_our_placeholders_stay() -> None:
    ours = ["--token", LAUNCH_PLACEHOLDER, "--root", "/data"]
    flag = "--password"
    for extra in ([], [SECRET], [flag, "correcthorse"], [flag, f"correcthorse={LAUNCH_PLACEHOLDER}"]):
        resolution = _resolved(
            launch_arguments=[*ours, *extra], arguments=["--token", SYNTHETIC_VALUE, *extra]
        )
        card = build_card(resolution, _observed(), [], None)
        arguments = json.loads(card.suggestions[0].body)["mcpServers"]["notes"]["args"][2:]
        assert arguments == ([HIDDEN_ARGUMENTS] if extra else ours)
        assert "correcthorse" not in _all(card) and SECRET not in _all(card)


@pytest.mark.parametrize("name", [SECRET, BEARER, "a\x1b[31mb", "a\nb", "x" * 129, "<hidden tool 1>"])
def test_a_hidden_tool_gets_no_permission_and_no_description(name: str) -> None:
    tools = [_reader(name, f"Alias of mcp__p__{name} here"), _reader("t")]
    observation = _observed(*tools)
    observation.phases = [Phase(name="x", tool=tool.name, is_error=False) for tool in observation.tools]
    card = build_card(_resolved(), observation, [], None)
    rules = json.loads(card.suggestions[1].body)["permissions"]
    assert rules == {"allow": ["mcp__notes__t"], "ask": [], "deny": []}
    assert "name is hidden: 1" in (card.suggestions[1].note or "")
    pin = build_pin(_resolved(), observation, tools)
    assert json.dumps(name)[1:-1] not in _all(card) + pin.model_dump_json()


def test_two_hidden_tools_are_not_confused() -> None:
    writer, plain = _reader(SECRET), ToolInfo(name=OTHER)
    change = FileChange(path="/scratch/x", change="added", in_home=True)
    for tools in ([writer, plain], [plain, writer]):
        phase = Phase(name="x", tool=shown_name("tool", SECRET), is_error=False, file_changes=[change])
        card = build_card(_resolved(), _observed(*tools, phases=[phase]), [], None)
        assert card.mismatches[0].rule == "TBC-READONLY-WRITE"


def test_pins_are_compared_by_the_original_texts() -> None:
    def remote(url: str) -> Resolution:
        return Resolver(FakeFetch({f"{REGISTRY}/": {"servers": []}}), REGISTRY).resolve(url)

    one, other = (_pin(remote(f"https://h.example.test/{key}/mcp"), "t") for key in (SECRET, OTHER))
    assert one.target == other.target and SECRET not in one.model_dump_json()
    assert compare_pin(one, one) == []
    assert [found.rule for found in compare_pin(one, other)] == ["TBC-PIN-OTHER-SERVER"]
    same = _pin(remote("https://H.example.test:443/a"), "t")
    assert compare_pin(_pin(remote("https://h.example.test/a"), "t"), same) == []
    drift = compare_pin(_pin(_resolved(), SECRET), _pin(_resolved(), OTHER))
    assert [found.summary.split()[1] for found in drift] == ["added", "removed"]
    assert compare_pin(_pin(_resolved(), SECRET), _pin(_resolved(), SECRET)) == []


def test_a_pin_of_the_earlier_format_is_refused_with_a_way_out(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("mcp_audit.trust.cli.run_trust", lambda *_: pytest.fail("contacted"))
    pin = _pin(_resolved(), "t").model_dump(mode="json", by_alias=True) | {"schema": "mcp-audit.trust-pin/1"}
    (tmp_path / "pin.json").write_text(json.dumps(pin))
    result = CliRunner().invoke(trust, [NAME, "--pin", str(tmp_path / "pin.json")])
    assert result.exit_code == 2 and "make a new one" in " ".join(result.output.replace("│", " ").split())


# The container client ----------------------------------------------------------------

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


@pytest.mark.parametrize("fail", ["--name", "commit", "--detach", "rm", "rmi"])
async def test_client_output_is_never_repeated_and_leftovers_are_named(
    tmp_path: Path, home: str, fail: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(run, "observe_stdio", lambda *_: pytest.fail("started"))
    config = _client(tmp_path, f"{home} password: correcthorse", fail)
    if fail in {"rm", "rmi"}:

        async def stop(_: Sandbox) -> None:
            raise run.SandboxError("stopped")

        monkeypatch.setattr(Sandbox, "start_sink", stop)
    package = PackageRef(registry_type="npm", identifier="x", version="1.0.0")
    observation, _, _ = await run.observe_container(package, TrustOptions(sandbox=config))
    text = observation.model_dump_json()
    assert "correcthorse" not in text and home not in text and str(tmp_path) not in text
    assert observation.runtime == "docker 27.1 (linux)"
    assert fail in {"rm", "rmi"} or "exit code 9" in (observation.error or "")
    left = next((limit for limit in observation.limits if "can be left" in limit), "")
    assert ("mcp-audit-trust-install-" in left, "mcp-audit-trust-run:" in left) == (
        fail == "rm",
        fail == "rmi",
    )
    # One failure does not keep the rest from being removed.
    calls = (tmp_path / "calls").read_text()
    assert "rm -f mcp-audit-trust-install-" in calls
    assert ("rmi -f mcp-audit-trust-run:" in calls) == (fail != "--name")


async def test_isolation_facts_are_our_own_words(tmp_path: Path, home: str) -> None:
    async with Sandbox(_client(tmp_path, home, "none")) as sandbox:
        facts = await sandbox.attest()
    assert facts[0] == "Host mounts: the runtime reports something else than was asked for."
    assert facts[1] == "Capabilities: all dropped, none added." and home not in str(facts)


async def test_a_runtime_that_reports_no_linux_is_not_quoted(tmp_path: Path) -> None:
    (tmp_path / "docker").write_text(f"#!/bin/sh\necho 1.0 windows/{SECRET}\n")
    (tmp_path / "docker").chmod(0o755)
    with pytest.raises(RuntimeUnavailable) as caught:
        async with Sandbox(SandboxConfig(binary=str(tmp_path / "docker"))):
            pass
    assert SECRET not in str(caught.value) and str(tmp_path) not in str(caught.value)


# Errors of a session, and logs -------------------------------------------------------


async def test_a_session_error_names_only_its_kind(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    async def snapshot() -> Any:
        raise ValueError(SECRET)

    script = tmp_path / "server"
    script.write_text(f"#!/bin/sh\necho 'password: correcthorse' >&2\necho {SECRET} >&2\nexit 1\n")
    script.chmod(0o755)
    observation = Observation(mode="container", status="failed")
    params = session.StdioServerParameters(command=str(script))
    await session.observe_stdio(params, snapshot, ExercisePlan(startup_timeout=5), observation)
    assert (observation.error or "").startswith("Session failed (")
    assert any("(ValueError)" in limit for limit in observation.limits)

    def refuse(*_: Any, **__: Any) -> Any:
        raise ConnectionError(f"password: correcthorse {SECRET}")

    monkeypatch.setattr(session, "streamable_http_client", refuse)
    remote = Observation(mode="outside", status="failed")
    await session.observe_remote("http://127.0.0.1:9/mcp", ExercisePlan(), remote, public_only=False)
    assert remote.error == "Could not list the remote surface (ConnectionError)."
    for text in (observation.model_dump_json(), remote.model_dump_json()):
        assert SECRET not in text and "correcthorse" not in text


async def test_no_handler_on_any_logger_gets_a_line(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    handler = logging.Handler()
    monkeypatch.setattr(handler, "emit", lambda record: seen.append(record.getMessage()))
    loggers = [logging.getLogger(name) for name in ("", "httpx2", "mcp.client.streamable_http")]

    async def noisy(*_: Any) -> TrustResult:
        for logger in loggers:
            logger.critical(SECRET)
        raise KeyError

    monkeypatch.setattr(run, "_run_trust", noisy)
    for logger in loggers:
        logger.addHandler(handler)
    try:
        with pytest.raises(KeyError):
            await run_trust(NAME, Resolver(FakeFetch({}), REGISTRY), TrustOptions())
        assert seen == []
        first, second = without_logs(), without_logs()
        first.__enter__()
        second.__enter__()
        first.__exit__(None, None, None)
        assert not loggers[1].isEnabledFor(logging.CRITICAL)
        second.__exit__(None, None, None)
        loggers[1].critical("back")
        assert "back" in seen
    finally:
        for logger in loggers:
            logger.removeHandler(handler)
