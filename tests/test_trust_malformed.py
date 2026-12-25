"""Malformed targets, published metadata and folders: a refusal or a card, never a traceback."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result

from mcp_audit.trust import run
from mcp_audit.trust.cli import trust
from mcp_audit.trust.models import Observation, PackageRef
from mcp_audit.trust.resolve import Resolver, TargetError, checked_url, parse_target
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
    result = CliRunner().invoke(trust, [form.format(SECRET)])
    assert result.exit_code == 2 and SECRET not in result.output


def _invoke(monkeypatch: pytest.MonkeyPatch, fetch: Any, *arguments: str) -> Result:
    monkeypatch.setattr("mcp_audit.trust.cli.default_fetcher", lambda _: fetch)
    return CliRunner().invoke(trust, [*arguments, "--registry-url", REGISTRY])


@pytest.mark.parametrize(
    "target", ["https://mcp.example.invalid/\udcffabc", "https://mcp.example.invalid/a\udcff"]
)
def test_a_target_with_an_invalid_byte_is_refused(monkeypatch: pytest.MonkeyPatch, target: str) -> None:
    monkeypatch.setattr("mcp_audit.trust.cli.run_trust", lambda *_: pytest.fail("contacted"))
    result = _invoke(monkeypatch, FakeFetch({}), target)
    assert result.exit_code == 2 and "not valid Unicode" in result.output


async def test_a_malformed_published_address_is_never_contacted(monkeypatch: pytest.MonkeyPatch) -> None:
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
        "http://host.example/mcp",
        "https://host.example/mcp?key=x",
    ):
        server["remotes"] = [{"type": "streamable-http", "url": url}]
        resolver = Resolver(FakeFetch(registry_routes(server)), REGISTRY)
        result = await run.run_trust(NAME, resolver, TrustOptions())
        reason = "not valid Unicode" if "\ud800" in url else "malformed"
        assert result.card.verdict == "incomplete" and reason in result.card.target.checks[-1].summary
        assert SECRET not in result.card.model_dump_json()
        assert "allow " not in json.dumps([s.body for s in result.card.suggestions])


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
SOUND = {"registryType": "npm", "identifier": "sound", "version": "1.0.0", "transport": {"type": "stdio"}}
REMOTE = {"type": "streamable-http", "url": "https://mcp.example.test/mcp"}


async def _assert_nothing_is_used(monkeypatch: pytest.MonkeyPatch, server: dict[str, Any]) -> str:
    monkeypatch.setattr(run, "observe_container", lambda *_: pytest.fail("installed"))
    monkeypatch.setattr(run, "observe_remote", lambda *_, **__: pytest.fail("contacted"))
    fetch = FakeFetch(registry_routes(server))
    result = await run.run_trust(NAME, Resolver(fetch, REGISTRY), TrustOptions())
    assert len(fetch.seen) == 1 and fetch.seen[0].startswith(REGISTRY)
    assert result.card.verdict == "incomplete" and SECRET not in result.card.model_dump_json()
    assert "npx" not in json.dumps([s.body for s in result.card.suggestions])
    return result.card.target.checks[-1].summary


@pytest.mark.parametrize("before", [True, False], ids=["first", "last"])
@pytest.mark.parametrize(
    "change",
    [
        {"identifier": f"{SECRET}\ud800"},
        {"identifier": 7},
        {"identifier": " "},
        {"version": 7},
        {"version": ""},
        {"version": " "},
        {"version": None},
        {"version": f"{SECRET}"},
        {"version": "^1.2.0"},
        {"version": "next"},
        {"registryType": ["npm"]},
        {"registryType": "pypi", "version": "1!2.0"},
        {"registryType": "pypi", "version": "1.0+linux"},
        {"registryBaseUrl": "https://npm.internal.example"},
        {"registryBaseUrl": "https://pypi.org"},
        {"registryType": "pypi", "registryBaseUrl": "https://registry.npmjs.org"},
        {"registryType": "oci", "registryBaseUrl": "https://registry.npmjs.org"},
        {"registryBaseUrl": None},
        {"transport": 7},
        {"transport": None},
        {"transport": "stdio"},
        {"transport": {"type": ""}},
        {"packageArguments": None},
        {"packageArguments": {"0": PACKAGE}},
        {"packageArguments": [PACKAGE, "--flag"]},
        {"packageArguments": [PACKAGE | {"value": 7}]},
        {"packageArguments": [PACKAGE | {"value": "a\0b"}]},
        {"packageArguments": [PACKAGE | {"type": 7}]},
        {"packageArguments": [PACKAGE | {"type": "named"}]},
        {"packageArguments": [PACKAGE | {"isRequired": "true"}]},
        {"environmentVariables": [{"name": 7}]},
        {"environmentVariables": [{"name": f"A={SECRET}"}]},
        {"version": "1.0.0-a..b"},
        {"version": "99999999999999999999.0.0"},
        {"environmentVariables": [{"name": "K", "default": None}]},
    ],
    ids=str,
)
async def test_one_malformed_package_stops_the_whole_entry(
    monkeypatch: pytest.MonkeyPatch, change: dict[str, Any], before: bool
) -> None:
    server = server_json(remotes=[REMOTE])
    odd = server["packages"][0] | {"identifier": "odd"} | change
    server["packages"] = [odd, SOUND] if before else [SOUND, odd]
    await _assert_nothing_is_used(monkeypatch, server)


REMOTES = [{"type": 7}, {"type": ""}, {"url": 7}, {"url": ""}, {"url": None}, {"url": "invalid"}]
REMOTES += [{"url": "https://u:p@host.example/mcp"}, {"url": "https://h.example:0/{a}"}]


@pytest.mark.parametrize(
    ("change", "where"),
    [({"remotes": [REMOTE, REMOTE | odd]}, "(remotes.1") for odd in REMOTES]
    + [({"packages": [{k: v for k, v in SOUND.items() if k != "transport"}]}, "(packages.0.transport: ")]
    + [
        ({"packages": None}, "(top level: "),
        ({"repository": 7}, "(repository: "),
        ({"name": SECRET}, "(name: "),
    ],
    ids=str,
)
async def test_any_other_malformed_part_stops_the_entry_and_is_named(
    monkeypatch: pytest.MonkeyPatch, change: dict[str, Any], where: str
) -> None:
    assert where in await _assert_nothing_is_used(monkeypatch, server_json(**change))


async def test_an_entry_for_another_version_is_not_used() -> None:
    resolver = Resolver(FakeFetch(registry_routes(server_json())), REGISTRY)
    assert resolver.resolve(f"{NAME}@1.2.3").package is not None
    assert resolver.resolve(f"{NAME}@latest").package is not None
    assert resolver.resolve(f"{NAME}@9.0.0").package is None


def test_sound_entries_of_every_kind_are_accepted() -> None:
    kinds = [
        SOUND | {"registryBaseUrl": "https://registry.npmjs.org"},
        SOUND | {"registryType": "pypi", "registryBaseUrl": "https://pypi.org", "version": "1.0rc1.post2"},
        SOUND | {"registryType": "oci", "registryBaseUrl": "https://docker.io", "identifier": "o/i:1"},
        SOUND | {"registryType": "mcpb", "identifier": "https://x.example/a.mcpb"},
    ]
    server = server_json(packages=kinds, remotes=[REMOTE, {"url": "https://{region}.example.test:{port}/x"}])
    routes = registry_routes(server) | {
        "https://registry.npmjs.org/sound/": {"name": "sound", "version": "1.0.0", "mcpName": NAME}
    }
    package = Resolver(FakeFetch(routes), REGISTRY).resolve(NAME).package
    assert package is not None and package.identifier == "sound"


@pytest.mark.parametrize(
    "answer",
    [
        [],
        {},
        {"name": "x"},
        {"name": "x", "version": 7},
        {"name": "x", "version": "latest"},
        {"name": "x", "version": SECRET},
        {"name": "y", "version": "1.2.3"},
        {"name": "x", "version": "1.2.3", "mcpName": None},
        {"name": "x", "version": "1.2.3", "scripts": {SECRET: 7}},
        {"name": "x", "version": "1.2.3", "project_urls": {SECRET: 7}},
    ],
    ids=str,
)
@pytest.mark.parametrize("version", ["", "1.2.3"])
@pytest.mark.parametrize("kind", ["npm", "pypi"])
def test_an_answer_that_names_no_single_release_is_not_used(kind: str, version: str, answer: Any) -> None:
    routes = {"https://registry.npmjs.org/x/": answer, "https://pypi.org/pypi/x/": {"info": answer}}
    at = {"npm": "@", "pypi": "=="}[kind] if version else ""
    resolution = Resolver(FakeFetch(routes), REGISTRY).resolve(f"{kind}:x{at}{version}")
    assert resolution.package is None and SECRET not in resolution.model_dump_json()


@pytest.mark.parametrize(
    ("asked", "answered"), [("1.0rc1", "2.0"), ("1.2.3", "1.2.30"), ("1.0", SECRET), ("1.0", "1.0.0")]
)
def test_a_pypi_answer_for_another_version_is_not_used_or_repeated(asked: str, answered: str) -> None:
    routes = {"https://pypi.org/pypi/x/": {"info": {"name": "x", "version": answered}}}
    resolution = Resolver(FakeFetch(routes), REGISTRY).resolve(f"pypi:x=={asked}")
    assert resolution.package is None and answered not in resolution.checks[-1].summary


@pytest.mark.parametrize(
    "target",
    ["npm:x@", "npm:x@next", "npm:x@1.2", "npm:x@v1.2.3", "npm:x@\u0661.2.3"]
    + ["pypi:x==", "pypi:x==1.0RC1", "pypi:x==1.0+linux", "pypi:x==1!2.0", "registry:a.b/c@"],
)
def test_a_version_that_is_not_exact_is_refused(target: str) -> None:
    with pytest.raises(TargetError):
        parse_target(target)


@pytest.mark.parametrize("answer", [500, 404, {"name": "@example-owner/notes-mcp", "version": "latest"}])
@pytest.mark.parametrize("nested", [True, False])
async def test_unreadable_package_data_clears_the_package(
    monkeypatch: pytest.MonkeyPatch, answer: Any, nested: bool
) -> None:
    monkeypatch.setattr(run, "observe_container", lambda *_: pytest.fail("installed"))
    routes = registry_routes(server_json())
    if nested:
        answer = {}
        for _ in range(200_000):
            answer = {"a": answer}
    routes["https://registry.npmjs.org/@example-owner/notes-mcp/"] = answer
    result = await run.run_trust(NAME, Resolver(FakeFetch(routes), REGISTRY), TrustOptions())
    assert result.card.target.package is None and result.card.verdict in {"incomplete", "do_not_install"}


def test_a_malformed_entry_also_stops_a_typed_package() -> None:
    server = server_json()
    server["packages"][0]["version"] = SECRET
    resolution = Resolver(FakeFetch(registry_routes(server)), REGISTRY).resolve(
        "npm:@example-owner/notes-mcp@1.2.3"
    )
    assert resolution.package is None and SECRET not in resolution.model_dump_json()


def test_real_addresses_are_accepted() -> None:
    for host in (
        "m\u00fcnchen.example",
        "xn--mnchen-3ya.example",
        "a_b.example",
        "a.example.",
        "[2001:db8::1]",
    ):
        url = f"https://{host}:8443/%20/\u00fc"
        assert checked_url(url) == url


@pytest.mark.parametrize(
    ("odd", "reason"),
    [
        ({"version": "1.0.0\ud800"}, "metadata could not be read"),
        ({"bin": {"a\ud800": "x"}}, "metadata could not be read"),
        ({"version": SECRET}, "no exact version"),
    ],
)
async def test_malformed_installed_metadata_still_gives_a_card(
    tmp_path: Path, odd: dict[str, Any], reason: str
) -> None:
    meta = {"version": "1.0.0", "bin": "cli.js"} | odd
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
    assert SECRET not in observation.model_dump_json() and reason in (observation.error or "")


@pytest.mark.parametrize(
    "text",
    ["mcp-name: com.example/notes/extra", "mcp-name: x", f"mcp-name: {SECRET}"]
    + ["mcp-name: com.example/notes mcp-name: com.example/other"],
)
def test_a_malformed_pypi_marker_is_not_looked_up(text: str) -> None:
    info = {"name": "x", "version": "1.0", "description": text}
    fetch = FakeFetch({"https://pypi.org/pypi/x/": {"info": info}})
    resolution = Resolver(fetch, REGISTRY).resolve("pypi:x==latest")
    # PyPI has no address for latest.
    assert fetch.seen == ["https://pypi.org/pypi/x/json"] and SECRET not in resolution.model_dump_json()
    assert [c.status for c in resolution.checks if c.id == "registry.identity"] == ["warn"]


@pytest.mark.parametrize(
    ("form", "owned"),
    [(form, True) for form in ("`{}`", "**{}**", "[//]: # ({})", "<p>{}</p>", '"{}"', "<!--{}-->", "{}.")]
    + [("mcp-name: com.example/other {}", True), ("{} mcp-name: com.example/other", True)]
    + [(form, False) for form in ("{}/extra", "{}-2", "{}.x", "{}\u00e9", "none")],
)
def test_the_expected_name_counts_as_any_one_whole_marker(form: str, owned: bool) -> None:
    server = server_json(packages=[SOUND | {"registryType": "pypi", "version": "latest"}])
    info = {"name": "sound", "version": "1.0", "description": form.format(f"mcp-name: {NAME}")}
    routes = registry_routes(server) | {"https://pypi.org/pypi/sound/json": {"info": info}}
    resolution = Resolver(FakeFetch(routes), REGISTRY).resolve(NAME)
    assert resolution.checks[-1].status == ("pass" if owned else "fail")


async def test_an_address_with_a_malformed_entry_is_not_contacted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(run, "observe_remote", lambda *_, **__: pytest.fail("contacted"))
    server = {"name": "com.example/x", "remotes": [{"url": "https://mcp.example.com/mcp"}], "packages": [7]}
    fetch = FakeFetch({f"{REGISTRY}/v0.1/servers?": {"servers": [{"server": server}]}})
    result = await run.run_trust("https://mcp.example.com/mcp", Resolver(fetch, REGISTRY), TrustOptions())
    assert result.card.verdict == "incomplete" and result.card.target.remote is None


def test_a_malformed_registry_answer_to_a_search_is_not_a_no() -> None:
    for answer in ([], {"servers": 7}, {"servers": [], "metadata": {"nextCursor": 7}}):
        fetch = FakeFetch({f"{REGISTRY}/v0.1/servers?": answer})
        resolution = Resolver(fetch, REGISTRY).resolve("https://mcp.example.com/mcp")
        assert resolution.checks[-1].status == "unknown" and resolution.registry_listed is None


async def test_a_refusal_while_connecting_suppresses_suggestions(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = iter(["93.184.216.34", "169.254.169.254"])
    monkeypatch.setattr("socket.getaddrinfo", lambda *_, **__: [(2, 1, 6, "", (next(answers), 443))])

    async def rebound(*_: Any, **__: Any) -> list[Any]:
        return [(2, 1, 6, "", (next(answers), 443))]

    monkeypatch.setattr("anyio.getaddrinfo", rebound)
    server = server_json(remotes=[REMOTE], packages=[])
    result = await run.run_trust(NAME, Resolver(FakeFetch(registry_routes(server)), REGISTRY), TrustOptions())
    observation, bodies = result.card.observation, json.dumps([s.body for s in result.card.suggestions])
    assert observation.status == "skipped" and "non-public" in (observation.error or "")
    assert "mcp.example.test" not in bodies and next(answers, None) is None


@pytest.mark.parametrize("address", ["https://[bad", "http://localhost:9"])
def test_an_unusable_registry_address_is_refused(monkeypatch: pytest.MonkeyPatch, address: str) -> None:
    monkeypatch.setattr("mcp_audit.trust.cli.run_trust", lambda *_: pytest.fail("contacted"))
    assert CliRunner().invoke(trust, [NAME, "--registry-url", address]).exit_code == 2
