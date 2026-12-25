"""Nothing that looks like a credential reaches a card, a pin or a message of `trust`."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from mcp_audit.models import ToolInfo
from mcp_audit.trust import run
from mcp_audit.trust.models import EnvVar, Observation, PackageRef, ToolSummary
from mcp_audit.trust.render import html, terminal
from mcp_audit.trust.resolve import Resolver, TargetError, parse_target
from mcp_audit.trust.run import TrustOptions, run_trust, synthetic_env
from mcp_audit.trust.sandbox import WITHHELD, RuntimeUnavailable, Sandbox, SandboxConfig, without_private_text
from mcp_audit.trust.session import ExercisePlan, observe_remote
from tests.test_trust_resolve import NAME, REGISTRY, FakeFetch, registry_routes, server_json

SECRET = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz123456"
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


async def test_a_long_remote_error_is_left_out(monkeypatch: pytest.MonkeyPatch) -> None:
    for size, withheld in ((10, False), (70_000, True)):

        def fail(*_: Any, size: int = size, **__: Any) -> None:
            raise RuntimeError(f"password={SECRET} " + "x" * size)

        monkeypatch.setattr("mcp_audit.trust.session.streamable_http_client", fail)
        observation = Observation(mode="outside", status="failed")
        await observe_remote("https://mcp.example.com/mcp", ExercisePlan(), observation)
        assert observation.error is not None and SECRET not in observation.error
        assert (WITHHELD in observation.error) == withheld
        assert ("xxx" in observation.error) != withheld


@pytest.mark.parametrize(
    ("printed", "runtime"),
    [
        ("27.3.1 linux/arm64", "docker 27.3.1 linux/arm64"),
        (
            f"warning: http://u:{SECRET}@p.example.test\n5.0.0-dev linux/amd64\nbye",
            "docker 5.0.0-dev linux/amd64",
        ),
        ("27.3.1 windows/amd64", None),
        (f"{SECRET} linux/amd64", None),
        ("", None),
    ],
)
async def test_only_the_version_line_of_the_runtime_is_used(
    tmp_path: Path, printed: str, runtime: str | None
) -> None:
    client = tmp_path / "docker"
    client.write_text(f"#!/bin/sh\n[ \"$1\" = version ] && cat <<'END'\n{printed}\nEND\nexit 0\n")
    client.chmod(0o755)
    sandbox = Sandbox(SandboxConfig(binary=str(client)))
    if runtime is not None:
        async with sandbox:
            assert sandbox.runtime == runtime
        return
    with pytest.raises(RuntimeUnavailable) as caught:
        await sandbox.__aenter__()
    assert SECRET not in str(caught.value) and str(tmp_path) not in str(caught.value)


def test_messages_name_neither_the_install_path_nor_a_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(RuntimeUnavailable, match="^docker is not installed") as missing:
        Sandbox(SandboxConfig(binary=str(tmp_path / "docker")))
    assert str(tmp_path) not in str(missing.value)
    with pytest.raises(TargetError) as unknown:
        parse_target(f"wss://bob:{SECRET}@mcp.example.com/mcp")
    assert SECRET not in str(unknown.value)
    monkeypatch.setenv("HOME", "/Users/made-up")
    text = without_private_text("http://%2fUsers%2Fmade-up%2F.docker/x /Users/made-up/y /Users/made-up2")
    assert text == "http://~%2F.docker/x ~/y /Users/made-up2"


def test_required_proxy_variables_stay_empty() -> None:
    names = ("HTTPS_PROXY", "no_proxy", "TOKEN")
    package = PackageRef(
        registry_type="npm", identifier="x", env=[EnvVar(name=name, required=True) for name in names]
    )
    assert list(synthetic_env(package)) == ["TOKEN"]
