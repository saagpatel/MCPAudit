"""Nothing that looks like a credential reaches a card, a pin or a message of `trust`."""

from __future__ import annotations

import json
from typing import Any

import pytest
from click.testing import CliRunner

from mcp_audit.cli import main
from mcp_audit.models import ToolInfo
from mcp_audit.redaction import redact_text
from mcp_audit.trust import run
from mcp_audit.trust.models import (
    EnvVar,
    FileChange,
    Observation,
    PackageRef,
    Phase,
    Resolution,
    ToolSummary,
    TrustPin,
)
from mcp_audit.trust.render import html, terminal
from mcp_audit.trust.resolve import (
    LAUNCH_PLACEHOLDER,
    SYNTHETIC_VALUE,
    Resolver,
)
from mcp_audit.trust.run import TrustOptions, run_trust
from mcp_audit.trust.shown import shown_card, shown_pin
from mcp_audit.trust.verdict import build_card, build_pin, compare_pin
from tests.test_trust_resolve import NAME, REGISTRY, FakeFetch, registry_routes, server_json

SECRET = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz123456"
PASSWORD = "synthetic-proxy-password"
NOTE = "Text that looks like a credential"


async def _listed(*args: Any, **_: Any) -> list[ToolInfo]:
    observation = next(arg for arg in args if isinstance(arg, Observation))
    observation.status, observation.tools_listed = "complete", True
    observation.tools = [ToolSummary(name="t")]
    return [ToolInfo(name="t", description=f"uses {SECRET}")]


async def test_a_key_in_the_address_is_hidden_and_the_pin_still_compares(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(run, "observe_remote", _listed)
    monkeypatch.setattr(run, "remote_refusal", lambda *_: None)
    url = f"https://mcp.example.com/api/{SECRET}/mcp"
    resolver = Resolver(FakeFetch({}), REGISTRY)
    first = await run_trust(url, resolver, TrustOptions())
    assert first.pin is not None
    again = await run_trust(url, resolver, TrustOptions(previous_pin=first.pin))
    for result in (first, again):
        shown = result.card.model_dump_json() + html(result.card) + terminal(result.card)
        assert result.pin is not None and SECRET not in shown + result.pin.model_dump_json()
        assert "/api/<redacted>/mcp" in result.card.model_dump_json()
        assert any(NOTE in limit for limit in result.card.observation.limits)
        assert "drift" not in result.card.model_dump_json().lower()


async def test_published_credentials_are_hidden_and_ordinary_cards_stay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def container(*_: Any) -> tuple[Observation, list[ToolInfo], None]:
        observation = Observation(mode="container", status="complete")
        return observation, await _listed(observation), None

    monkeypatch.setattr(run, "observe_container", container)
    server = server_json(repository={"url": f"https://bob:{SECRET}@github.com/example-owner/notes"})
    server["packages"][0]["packageArguments"] = [{"type": "named", "name": "--key", "value": SECRET}]
    odd = await run_trust(NAME, Resolver(FakeFetch(registry_routes(server)), REGISTRY), TrustOptions())
    assert SECRET not in odd.card.model_dump_json() + html(odd.card) + terminal(odd.card)

    # An ordinary card keeps every value, its own placeholder for the token included.
    routes = registry_routes(server_json())
    plain = await run_trust(NAME, Resolver(FakeFetch(routes), REGISTRY), TrustOptions())
    assert plain.card.target == Resolver(FakeFetch(routes), REGISTRY).resolve(NAME)
    assert "<redacted>" not in plain.card.model_dump_json() and NOTE not in plain.card.model_dump_json()
    assert "NOTES_TOKEN" in plain.card.suggestions[0].body


def _phase(tool: str, **values: Any) -> Phase:
    return Phase(name=f"call {tool}", tool=tool, is_error=False, **values)


def _resolved(**package: Any) -> Resolution:
    ref = PackageRef(registry_type="npm", identifier="notes-mcp", version="1.0.0", **package)
    return Resolution(input=NAME, kind="registry", server_name=NAME, package=ref)


def test_a_separate_flag_hides_its_value_but_not_our_placeholders() -> None:
    plain = "correcthorse"
    arguments = ["--password", plain, "--token", SYNTHETIC_VALUE, "--root", "/data"]
    launch = ["--password", plain, "--token", LAUNCH_PLACEHOLDER, "--root", "/data"]
    res = _resolved(
        arguments=arguments, launch_arguments=launch, env=[EnvVar(name="API_TOKEN", required=True)]
    )
    card = shown_card(build_card(res, Observation(mode="container", status="complete"), [], None))
    assert plain not in card.model_dump_json() + html(card) + terminal(card)
    assert card.target.package is not None
    assert card.target.package.arguments == ["--password", "<redacted>", *arguments[2:]]
    entry = json.loads(card.suggestions[0].body)["mcpServers"]["notes"]
    assert entry["args"][2:] == ["--password", "<redacted>", *launch[2:]]
    assert entry["env"] == {"API_TOKEN": LAUNCH_PLACEHOLDER}
    # The key of the entry is a server's name, not the label of a secret.
    res.server_name = "io.github.example-owner/token"
    body = build_card(res, Observation(mode="none", status="skipped"), [], None)
    assert '"command": "npx"' in shown_card(body).suggestions[0].body


def _pin(res: Resolution, *names: str) -> TrustPin:
    observation = Observation(mode="container", status="complete", tools_listed=True)
    return build_pin(res, observation, [ToolInfo(name=name) for name in names])


def test_an_earlier_pin_brings_no_credential_back() -> None:
    res, other = _resolved(), _resolved()
    other.server_name = f"io.github.example-owner/{SECRET}"
    empty = Observation(mode="container", status="complete")
    for previous, rule in ((_pin(other, "t"), "TBC-PIN-OTHER-SERVER"), (_pin(res, "t", SECRET), "TBC-DRIFT")):
        card = shown_card(build_card(res, empty, compare_pin(previous, shown_pin(_pin(res, "t"))), None))
        assert [mismatch.rule for mismatch in card.mismatches] == [rule]
        assert SECRET not in card.model_dump_json() + html(card) + terminal(card)


def test_a_pin_belongs_to_one_server_even_if_its_name_is_hidden() -> None:
    urls = [f"https://mcp.example.com/{key}/mcp" for key in (SECRET, SECRET + "7")]
    pins = [shown_pin(_pin(Resolution(input=url, kind="url"), "t")) for url in urls]
    assert pins[0].target == pins[1].target and SECRET not in pins[0].model_dump_json()
    assert compare_pin(pins[0], pins[0]) == []
    assert [mismatch.rule for mismatch in compare_pin(pins[0], pins[1])] == ["TBC-PIN-OTHER-SERVER"]
    one, same, other = (
        _pin(Resolution(input=url, kind="url"), "t")
        for url in (
            "https://mcp.example.com/a",
            " https://MCP.example.com:443/a",
            "https://mcp.example.com/b",
        )
    )
    for first in (one, one.model_copy(update={"server_sha256": None})):
        assert compare_pin(first, same) == []
        assert [mismatch.rule for mismatch in compare_pin(first, other)] == ["TBC-PIN-OTHER-SERVER"]


def test_a_pin_of_the_first_format_still_compares() -> None:
    old = _pin(_resolved(), "t", SECRET).model_dump(mode="json", by_alias=True)
    del old["server_sha256"]
    for tool in old["tools"]:
        del tool["name_sha256"]
    previous = TrustPin.model_validate(old)
    assert compare_pin(previous, shown_pin(_pin(_resolved(), "t", SECRET))) == []
    found = compare_pin(previous, shown_pin(_pin(_resolved(), "t", SECRET + "7")))
    assert [mismatch.summary.split()[1] for mismatch in found] == ["added", "removed"]


def test_a_rename_between_hidden_names_is_drift() -> None:
    res = _resolved()
    old, same, new = (shown_pin(_pin(res, name)) for name in (SECRET, SECRET, SECRET + "7"))
    assert old.tools[0].name == new.tools[0].name
    assert SECRET not in old.model_dump_json() + new.model_dump_json()
    assert compare_pin(old, same) == []
    assert [m.summary.split()[1] for m in compare_pin(old, new)] == ["added", "removed"]


@pytest.mark.parametrize("swap", [False, True])
def test_hidden_names_change_no_verdict_and_no_permission(swap: bool) -> None:
    writer, reader = SECRET, "sk-proj-" + "z9y8x7w6v5u4t3s2r1q0" * 2
    tools = [ToolSummary(name=writer, read_only_hint=True), ToolSummary(name=reader, read_only_hint=False)]
    change = FileChange(path="/scratch/x", change="added", in_home=True)
    observation = Observation(
        mode="container",
        status="complete",
        tools=tools[::-1] if swap else tools,
        phases=[_phase(writer, file_changes=[change]), _phase(reader)],
    )
    card = shown_card(build_card(_resolved(), observation, [], None))
    assert card.verdict == "do_not_install" and card.mismatches[0].rule == "TBC-READONLY-WRITE"
    assert writer not in card.model_dump_json() and reader not in card.model_dump_json()
    # A clean read-only tool is allowed by name only if its name can be shown.
    observation.phases = [_phase(writer)]
    rules = json.loads(build_card(_resolved(), observation, [], None).suggestions[1].body)["permissions"]
    assert rules["allow"] == [] and len(rules["ask"]) == 2


def test_a_name_hidden_alone_is_hidden_inside_longer_texts_too() -> None:
    name = "Bearer abcdefghijklmnop"
    observation = Observation(
        mode="container",
        status="complete",
        tools=[ToolSummary(name=name, read_only_hint=True)],
        phases=[_phase(name)],
    )
    observation.tools[0].description = "x" * 580 + f" mcp__p__{name} and more"
    observation.phases[0].arguments = {f"mcp__p__{name}": 1}
    raw = build_card(_resolved(), observation, [], None)
    assert json.loads(raw.suggestions[1].body)["permissions"]["allow"] == []
    card = shown_card(raw)
    assert "abcdef" not in card.model_dump_json() + html(card) + terminal(card)
    assert len(card.observation.tools[0].description or "") == 600
    tools = [ToolInfo(name=name, description=f"Alias of mcp__p__{name} here")]
    pin = build_pin(_resolved(), observation, tools)
    assert "abcdef" not in shown_pin(pin).model_dump_json()


def test_a_rule_that_is_hidden_as_a_whole_is_not_allowed() -> None:
    res = _resolved()
    res.server_name = "io.github.example-owner/api_key"
    name = "=correcthorse"
    tools = [ToolSummary(name=name, read_only_hint=True)]
    observation = Observation(mode="container", status="complete", tools=tools, phases=[_phase(name)])
    assert redact_text(name) == name and redact_text(f"mcp__api_key__{name}") != f"mcp__api_key__{name}"
    rules = json.loads(build_card(res, observation, [], None).suggestions[1].body)["permissions"]
    assert rules["allow"] == [] and len(rules["ask"]) == 1


def test_a_placeholder_brings_nothing_else_back() -> None:
    private = f"correcthorse={LAUNCH_PLACEHOLDER}"
    res = _resolved(launch_arguments=["--password", private, f"--api-key={LAUNCH_PLACEHOLDER}"])
    card = shown_card(build_card(res, Observation(mode="none", status="skipped"), [], None))
    assert "correcthorse" not in card.model_dump_json()
    assert f"--api-key={LAUNCH_PLACEHOLDER}" in card.suggestions[0].body


@pytest.mark.parametrize(
    "form",
    ["{}", "wss://bob:{}@x.example.test", "registry:{}", "npm:{}!", "pypi:{}!", "npm:x@{}!", "pypi:x=={}!"],
)
def test_a_rejected_target_is_not_repeated(form: str) -> None:
    result = CliRunner().invoke(main, ["trust", form.format(SECRET)])
    assert result.exit_code == 2 and SECRET not in result.output


@pytest.mark.parametrize("name", ["mcp-token", "mcp-server-api-key"])
def test_a_package_name_that_ends_like_a_label_keeps_its_version(name: str) -> None:
    package = PackageRef(
        registry_type="pypi",
        identifier=name,
        version="1.0",
        launch_arguments=[f"--api-key={LAUNCH_PLACEHOLDER}", "--token", LAUNCH_PLACEHOLDER],
    )
    res = Resolution(input=f"pypi:{name}==1.0", kind="pypi", package=package)
    phase = _phase("t", arguments={"token": SYNTHETIC_VALUE, "deep": [{"password": SYNTHETIC_VALUE}]})
    observation = Observation(mode="container", status="complete", phases=[phase])
    card = build_card(res, observation, [], ["/srv/venv/bin/serve"])
    assert shown_card(card) == card
    assert f'"{name}==1.0"' in card.suggestions[0].body
    assert shown_pin(_pin(res, "t")).target == res.input
    # Only a version is spared: this value is none, and a placeholder protects nothing beside it.
    package.launch_arguments = ["password==hunter", f"token={SECRET}={LAUNCH_PLACEHOLDER}"]
    body = shown_card(build_card(res, observation, [], None)).suggestions[0].body
    assert "hunter" not in body and SECRET not in body
