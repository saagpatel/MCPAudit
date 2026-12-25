"""Malformed targets, published metadata and folders: a refusal or a card, never a traceback."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result

from mcp_audit.cli import main
from mcp_audit.trust import run
from mcp_audit.trust.models import EnvVar, Observation, PackageRef, endpoint
from mcp_audit.trust.resolve import Resolver, TargetError, parse_target
from mcp_audit.trust.run import TrustOptions
from mcp_audit.trust.sandbox import SandboxConfig
from mcp_audit.trust.verdict import build_card
from tests.test_trust_resolve import NAME, REGISTRY, FakeFetch, registry_routes, server_json

SECRET = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz123456"


@pytest.mark.parametrize(
    "form",
    ["{}", "wss://bob:{}@x.example.test", "registry:{}", "npm:{}!", "pypi:{}!", "npm:x@{}!", "pypi:x=={}!"],
)
def test_a_rejected_target_is_not_repeated(monkeypatch: pytest.MonkeyPatch, form: str) -> None:
    monkeypatch.setattr("mcp_audit.trust.cli.run_trust", lambda *_: pytest.fail("contacted"))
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
        "//host.example/mcp",
        "ftp://host.example/mcp",
        "https://host.example:0/mcp",
        f"https://{'a' * 64}.example/mcp",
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


PACKAGE = {"type": "positional", "value": "x"}


@pytest.mark.parametrize(
    "change",
    [
        {"identifier": f"{SECRET}\ud800"},
        {"identifier": 7},
        {"version": f"{SECRET}\ud800"},
        {"version": 7},
        {"version": ""},
        {"version": " "},
        {"registryType": ["npm"]},
        {"registryBaseUrl": "https://npm.internal.example"},
        {"transport": 7},
        {"transport": "stdio"},
        {"transport": {"type": ""}},
        {"packageArguments": {"0": PACKAGE}},
        {"packageArguments": [PACKAGE, "--flag"]},
        {"packageArguments": [PACKAGE | {"value": 7}]},
        {"packageArguments": [PACKAGE | {"value": "--x\ud800"}]},
        {"packageArguments": [PACKAGE | {"type": 7}]},
        {"packageArguments": [PACKAGE | {"type": "named"}]},
        {"packageArguments": [PACKAGE | {"isRequired": "true"}]},
        {"environmentVariables": [{"name": 7}]},
        {"environmentVariables": [{"name": "K\ud800"}]},
    ],
    ids=str,
)
async def test_a_malformed_package_is_neither_looked_up_nor_run(
    monkeypatch: pytest.MonkeyPatch, change: dict[str, Any]
) -> None:
    monkeypatch.setattr(run, "observe_container", lambda *_: pytest.fail("installed"))
    monkeypatch.setattr(run, "observe_remote", lambda *_, **__: pytest.fail("contacted"))
    server = server_json(remotes=[{"type": "streamable-http", "url": "https://mcp.example.test/mcp"}])
    server["packages"][0] |= change
    fetch = FakeFetch(registry_routes(server))
    result = await run.run_trust(NAME, Resolver(fetch, REGISTRY), TrustOptions())
    assert fetch.seen and all(url.startswith(REGISTRY) for url in fetch.seen)
    assert result.card.verdict == "incomplete" and SECRET not in result.card.model_dump_json()
    assert "npx" not in json.dumps([s.body for s in result.card.suggestions])


@pytest.mark.parametrize("change", [{"type": 7}, {"type": ""}, {"url": 7}, {"url": ""}], ids=str)
async def test_a_malformed_remote_is_not_contacted(
    monkeypatch: pytest.MonkeyPatch, change: dict[str, Any]
) -> None:
    monkeypatch.setattr(run, "observe_remote", lambda *_, **__: pytest.fail("contacted"))
    remote = {"type": "streamable-http", "url": "https://mcp.example.test/mcp"} | change
    server = server_json(remotes=[remote], packages=[])
    result = await run.run_trust(NAME, Resolver(FakeFetch(registry_routes(server)), REGISTRY), TrustOptions())
    assert result.card.verdict == "incomplete"


@pytest.mark.parametrize("answer", [[], {}, {"version": ""}, {"version": 7}, {"version": "9.9.9"}], ids=str)
@pytest.mark.parametrize("target", ["npm:x@1.2.3", "pypi:x==1.2.3"])
def test_an_answer_about_another_version_is_not_used(target: str, answer: Any) -> None:
    routes = {"https://registry.npmjs.org/x/": answer, "https://pypi.org/pypi/x/": {"info": answer}}
    assert Resolver(FakeFetch(routes), REGISTRY).resolve(target).package is None


def test_a_malformed_entry_also_stops_a_typed_package() -> None:
    server = server_json()
    server["packages"][0]["transport"] = 7
    resolution = Resolver(FakeFetch(registry_routes(server)), REGISTRY).resolve(
        "npm:@example-owner/notes-mcp@1.2.3"
    )
    assert resolution.package is None


@pytest.mark.parametrize(
    ("asked", "answered", "same"),
    [
        ("2025.09.01", "2025.9.1", True),
        ("1.0rc1", "1.0.0rc1", True),
        ("1.0.0", "1", True),
        ("1.10", "1.1", False),
        ("10.0", "1", False),
        ("1!2.0", "9.9", False),
        ("1!2.0", "1!2", True),
    ],
)
def test_spellings_of_one_pypi_release(asked: str, answered: str, same: bool) -> None:
    routes = {"https://pypi.org/pypi/x/": {"info": {"version": answered}}}
    package = Resolver(FakeFetch(routes), REGISTRY).resolve(f"pypi:x=={asked}").package
    assert (package is not None) == same


def test_pypi_answers_are_about_the_name_asked_for() -> None:
    routes = {"https://pypi.org/pypi/x/": {"info": {"name": "other", "version": "1.2"}}}
    package = Resolver(FakeFetch(routes), REGISTRY).resolve("pypi:x==1.2.0").package
    assert package is not None and (package.identifier, package.version) == ("x", "1.2")
    assert parse_target("pypi:x==1!2.0").version == "1!2.0"


@pytest.mark.parametrize("target", ["npm:x@", "pypi:x==", "registry:a.b/c@"])
def test_an_empty_version_is_not_the_latest(target: str) -> None:
    with pytest.raises(TargetError):
        parse_target(target)


def test_real_addresses_are_accepted() -> None:
    for host in (
        "m\u00fcnchen.example",
        "mu\u0308nchen.example",
        "\u0909\u0926\u093e\u0939\u0930\u0923.example",
        "xn--mnchen-3ya.example",
        "a_b.example",
        "a.example.",
        "[2001:db8::1]",
        "127.0.0.1",
    ):
        assert endpoint(f"https://{host}:8443/%20/\u00fc")[1] == 8443


@pytest.mark.parametrize("odd", ["version", "command"])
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
    package = PackageRef(registry_type="npm", identifier="x", version="1.0.0")
    options = TrustOptions(sandbox=SandboxConfig(binary=str(client)))
    observation, _, _ = await run.observe_container(package, options)
    assert observation.model_dump_json() and package.model_dump_json()
    assert observation.image is None and odd in (observation.error or "")


@pytest.mark.parametrize("name", [f"{SECRET}/\ud800", 7])
def test_a_malformed_registry_name_in_a_package_is_not_looked_up(name: object) -> None:
    npm = {"name": "x", "version": "1.0.0", "mcpName": name, "bin": "c.js"}
    fetch = FakeFetch({"https://registry.npmjs.org/x/": npm})
    resolution = Resolver(fetch, REGISTRY).resolve("npm:x@1.0.0")
    assert len(fetch.seen) == 1 and not any(SECRET in check.summary for check in resolution.checks)
    assert "warn" in [check.status for check in resolution.checks if check.id == "registry.identity"]


def test_a_malformed_registry_address_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("mcp_audit.trust.cli.run_trust", lambda *_: pytest.fail("contacted"))
    result = CliRunner().invoke(main, ["trust", NAME, "--registry-url", "https://[bad"])
    assert result.exit_code == 2 and "Not an address" in result.output
