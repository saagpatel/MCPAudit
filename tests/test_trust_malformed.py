"""Malformed targets, published metadata and folders: a refusal or a card, never a traceback."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result

from mcp_audit.cli import main
from mcp_audit.trust import run
from mcp_audit.trust.models import EnvVar, Observation, PackageRef
from mcp_audit.trust.resolve import Resolver
from mcp_audit.trust.run import TrustOptions
from mcp_audit.trust.sandbox import SandboxConfig
from mcp_audit.trust.verdict import build_card
from tests.test_trust_resolve import NAME, REGISTRY, FakeFetch, registry_routes, server_json

SECRET = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz123456"


@pytest.mark.parametrize(
    "form",
    ["{}", "wss://bob:{}@x.example.test", "registry:{}", "npm:{}!", "pypi:{}!", "npm:x@{}!", "pypi:x=={}!"],
)
def test_a_rejected_target_is_not_repeated(form: str) -> None:
    result = CliRunner().invoke(main, ["trust", form.format(SECRET)])
    assert result.exit_code == 2 and SECRET not in result.output


@pytest.mark.parametrize("field", ["identifier", "version", "variable"])
async def test_rejected_package_data_is_not_repeated(tmp_path: Path, field: str) -> None:
    client = tmp_path / "docker"
    client.write_text('#!/bin/sh\n[ "$1" = version ] && echo "1 linux/any" && exit 0\nexit 9\n')
    client.chmod(0o755)
    package = PackageRef(registry_type="npm", identifier="x", version="1.0.0")
    if field == "variable":
        package.env = [EnvVar(name=f"A={SECRET}", required=True)]
    else:
        setattr(package, field, f"{SECRET}!")
    options = TrustOptions(sandbox=SandboxConfig(binary=str(client)))
    observation, _, _ = await run.observe_container(package, options)
    assert observation.error is not None and "package" in observation.error
    assert SECRET not in observation.model_dump_json(exclude={"synthetic_env"})


def test_published_text_with_half_a_character_still_gives_a_whole_card() -> None:
    npm = {"name": "x\ud800", "version": "1.0.0", "repository": "https://github.com/o/\ud800", "bin": "c.js"}
    fetch = FakeFetch({"https://registry.npmjs.org/x/": npm, REGISTRY: {"servers": []}})
    resolution = Resolver(fetch, REGISTRY).resolve("npm:x@1.0.0")
    assert resolution.checks
    build_card(resolution, Observation(mode="none", status="skipped"), [], None).model_dump_json()


def _invoke(monkeypatch: pytest.MonkeyPatch, fetch: Any, *arguments: str) -> Result:
    monkeypatch.setattr("mcp_audit.trust.cli.default_fetcher", lambda _: fetch)
    return CliRunner().invoke(main, ["trust", *arguments, "--registry-url", REGISTRY])


@pytest.mark.parametrize(
    "target", ["https://mcp.example.invalid/\udcffabc", "https://mcp.example.invalid/a\udcff"]
)
def test_a_target_with_an_invalid_byte_is_never_contacted(
    monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    monkeypatch.setattr("mcp_audit.trust.cli.run_trust", lambda *_: pytest.fail("contacted"))
    result = _invoke(monkeypatch, FakeFetch({}), target)
    assert result.exit_code == 2 and "not valid Unicode" in result.output


async def test_a_malformed_published_address_is_never_contacted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("socket.getaddrinfo", lambda *_, **__: pytest.fail("looked up"))
    monkeypatch.setattr(run, "observe_remote", lambda *_, **__: pytest.fail("contacted"))
    server = server_json()
    del server["packages"]
    for url in (
        "https://mcp.example\ud800.test/mcp",
        f"https://user:{SECRET}/mcp",
        "https://[bad",
        "https:///mcp",
        "https://bad host.example/mcp",
        "https://a..b/mcp",
        "https://a\t.example/mcp",
    ):
        server["remotes"] = [{"type": "streamable-http", "url": url}]
        resolver = Resolver(FakeFetch(registry_routes(server)), REGISTRY)
        result = await run.run_trust(NAME, resolver, TrustOptions())
        reason = "not valid Unicode" if "\ud800" in url else "malformed"
        assert result.card.observation.error is not None and reason in result.card.observation.error
        assert "allow " not in json.dumps([s.body for s in result.card.suggestions])


def test_deeply_nested_published_data_gives_a_card(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def fetch(url: str) -> Any:
        raise RecursionError

    result = _invoke(monkeypatch, fetch, NAME, "--out", str(tmp_path / "out"))
    assert isinstance(result.exception, SystemExit) and (tmp_path / "out/card.json").exists()


@pytest.mark.parametrize("form", [[], ["--json"]])
@pytest.mark.parametrize(("verdict", "code"), [("no_mismatches_observed", 3), ("do_not_install", 1)])
def test_a_folder_that_cannot_be_written_does_not_lose_the_verdict(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, form: list[str], verdict: str, code: int
) -> None:
    resolution = Resolver(FakeFetch(registry_routes(server_json())), REGISTRY).resolve(NAME)
    card = build_card(resolution, Observation(mode="none", status="skipped"), [], None)

    async def known(*_: Any) -> run.TrustResult:
        return run.TrustResult(card=card.model_copy(update={"verdict": verdict}), pin=None)

    monkeypatch.setattr("mcp_audit.trust.cli.run_trust", known)
    (tmp_path / "file").write_text("")
    result = _invoke(monkeypatch, FakeFetch({}), NAME, "--out", str(tmp_path / "file/out"), *form)
    assert result.exit_code == code
    assert "Not every file could be written (NotADirectoryError)" in result.stderr
    if form:
        assert json.loads(result.stdout)["verdict"] == verdict
    else:
        assert verdict.replace("_", " ").upper() in result.stdout.upper().replace("_", " ")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("identifier", f"{SECRET}\ud800"),
        ("version", f"{SECRET}\ud800"),
        ("version", 7),
        ("version", ["1.0.0"]),
    ],
)
def test_malformed_package_data_is_not_looked_up(field: str, value: object) -> None:
    server = server_json()
    server["packages"][0][field] = value
    fetch = FakeFetch(registry_routes(server))
    resolution = Resolver(fetch, REGISTRY).resolve(NAME)
    assert fetch.seen and all(url.startswith(REGISTRY) for url in fetch.seen)
    assert "package.malformed" in [check.id for check in resolution.checks]
    assert not any(SECRET in check.summary for check in resolution.checks)


@pytest.mark.parametrize("odd", ["version", "variable", "argument", "command"])
async def test_half_a_character_in_metadata_still_gives_a_card(tmp_path: Path, odd: str) -> None:
    command = {"a\ud800": "x"} if odd == "command" else "cli.js"
    meta = {"version": "1.0.0\ud800" if odd == "version" else "1.0.0", "bin": command}
    (tmp_path / "meta").write_text("MCPAUDIT_META=" + json.dumps(meta))
    client = tmp_path / "docker"
    client.write_text(
        '#!/bin/sh\n[ "$2" = --detach ] && exit 1\n'
        f'case "$1" in version) echo "1 linux/any";; run) cat {tmp_path}/meta;; esac\n'
    )
    client.chmod(0o755)
    server = server_json()
    name = "K\ud800" if odd == "variable" else "K"
    server["packages"][0]["environmentVariables"] = [{"name": name, "isRequired": True}]
    if odd == "argument":
        server["packages"][0]["packageArguments"] = [{"type": "positional", "value": "--x\ud800"}]
    package = Resolver(FakeFetch(registry_routes(server)), REGISTRY).resolve(NAME).package
    assert package is not None
    options = TrustOptions(sandbox=SandboxConfig(binary=str(client)))
    observation, _, _ = await run.observe_container(package, options)
    assert observation.model_dump_json() and package.model_dump_json()
    assert (observation.image is None and odd in (observation.error or "")) == (odd != "version")


@pytest.mark.parametrize("name", [f"{SECRET}/\ud800", 7])
def test_a_malformed_registry_name_in_a_package_is_not_looked_up(name: object) -> None:
    npm = {"name": "x", "version": "1.0.0", "mcpName": name, "bin": "c.js"}
    fetch = FakeFetch({"https://registry.npmjs.org/x/": npm})
    resolution = Resolver(fetch, REGISTRY).resolve("npm:x@1.0.0")
    assert len(fetch.seen) == 1 and not any(SECRET in check.summary for check in resolution.checks)
    assert "fail" in [check.status for check in resolution.checks if check.id == "registry.identity"]


async def test_a_package_with_a_malformed_transport_or_argument_is_not_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = server_json()
    server["packages"][0]["transport"] = {"type": 7}
    result = await run.run_trust(NAME, Resolver(FakeFetch(registry_routes(server)), REGISTRY), TrustOptions())
    assert result.card.observation.mode == "none"
    server = server_json()
    server["packages"][0]["packageArguments"] = [{"type": "positional", "value": 7}]
    resolution = Resolver(FakeFetch(registry_routes(server)), REGISTRY).resolve(NAME)
    assert "package.malformed" in [check.id for check in resolution.checks]
