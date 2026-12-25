"""Malformed targets, published metadata and folders: a refusal or a card, never a traceback."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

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


@pytest.mark.parametrize(
    "target", ["https://mcp.example.invalid/\udcffabc", "https://mcp.example.invalid/a\udcff"]
)
def test_a_target_with_an_invalid_byte_is_refused(monkeypatch: pytest.MonkeyPatch, target: str) -> None:
    monkeypatch.setattr("mcp_audit.trust.cli.run_trust", lambda *_: pytest.fail("contacted"))
    result = CliRunner().invoke(trust, [target])
    assert result.exit_code == 2 and "not valid Unicode" in result.output


@pytest.mark.parametrize(("verdict", "code"), [("no_mismatches_observed", 3), ("do_not_install", 1)])
def test_a_folder_that_cannot_be_written_does_not_lose_the_verdict(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, verdict: str, code: int
) -> None:
    resolution = Resolver(FakeFetch({}), REGISTRY).resolve(NAME)
    card = build_card(resolution, Observation(mode="none", status="skipped"), [], None)

    async def known(*_: Any) -> run.TrustResult:
        return run.TrustResult(card=card.model_copy(update={"verdict": verdict}), pin=None)

    monkeypatch.setattr("mcp_audit.trust.cli.run_trust", known)
    (tmp_path / "file").write_text("")
    result = CliRunner().invoke(trust, [NAME, "--out", str(tmp_path / "file/out"), "--json"])
    assert result.exit_code == code and json.loads(result.stdout)["verdict"] == verdict
    assert "Not every file could be written (NotADirectoryError)" in result.stderr


def test_a_long_name_does_not_lose_the_verdict(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("mcp_audit.trust.cli.default_fetcher", lambda _: FakeFetch({}))
    monkeypatch.chdir(tmp_path)
    assert CliRunner().invoke(trust, ["registry:a.b/" + "x" * 300]).exit_code == 1
    assert list(tmp_path.glob("mcp-audit-trust/" + "x" * 64 + "-*/card.json"))


PACKAGE: dict[str, Any] = {"type": "positional", "value": "x"}
SOUND = {"registryType": "npm", "identifier": "sound", "version": "1.0.0", "transport": {"type": "stdio"}}
REMOTE: dict[str, Any] = {"type": "streamable-http", "url": "https://mcp.example.test/mcp"}


async def _assert_nothing_is_used(monkeypatch: pytest.MonkeyPatch, server: dict[str, Any]) -> str:
    monkeypatch.setattr(run, "observe_container", lambda *_: pytest.fail("installed"))
    monkeypatch.setattr(run, "observe_remote", lambda *_, **__: pytest.fail("contacted"))
    fetch = FakeFetch(registry_routes(server))
    result = await run.run_trust(NAME, Resolver(fetch, REGISTRY), TrustOptions())
    assert len(fetch.seen) == 1 and fetch.seen[0].startswith(REGISTRY)
    assert result.card.verdict == "incomplete" and SECRET not in result.card.model_dump_json()
    assert "npx" not in json.dumps([s.body for s in result.card.suggestions])
    return result.card.target.checks[-1].summary


NPM, PYPI = "https://registry.npmjs.org", "https://pypi.org"
VERSIONS = [7, "", " ", None, SECRET, "^1.2.0", "next", "1.0.0-a..b", "99999999999999999999.0.0"]
ARGUMENTS: list[Any] = [
    None,
    {"0": PACKAGE},
    [PACKAGE, "--flag"],
    *([PACKAGE | {"value": odd}] for odd in (7, "a\0b")),
]
ARGUMENTS += [[PACKAGE | odd] for odd in ({"type": 7}, {"type": "named"}, {"isRequired": "true"})]
VARIABLES = [{"name": 7}, {"name": f"A={SECRET}"}, {"name": "K", "default": None}]


@pytest.mark.parametrize("before", [True, False], ids=["first", "last"])
@pytest.mark.parametrize(
    "change",
    [{"identifier": odd} for odd in (f"{SECRET}\ud800", 7, " ")]
    + [{"version": odd} for odd in VERSIONS]
    + [{"registryType": "pypi", "version": odd} for odd in ("1!2.0", "1.0+linux")]
    + [{"registryType": ["npm"]}, {"registryType": "pypi", "registryBaseUrl": NPM}]
    + [{"registryBaseUrl": odd} for odd in ("https://npm.internal.example", PYPI, None)]
    + [{"registryType": "oci", "registryBaseUrl": NPM}]
    + [{"transport": odd} for odd in (7, None, "stdio", {"type": ""})]
    + [{"packageArguments": odd} for odd in ARGUMENTS]
    + [{"environmentVariables": [odd]} for odd in VARIABLES],
    ids=str,
)
async def test_one_malformed_package_stops_the_whole_entry(
    monkeypatch: pytest.MonkeyPatch, change: dict[str, Any], before: bool
) -> None:
    server = server_json(remotes=[REMOTE])
    odd = server["packages"][0] | {"identifier": "odd"} | change
    server["packages"] = [odd, SOUND] if before else [SOUND, odd]
    await _assert_nothing_is_used(monkeypatch, server)


REMOTES: list[dict[str, Any]] = [{"type": 7}, {"type": ""}, {"url": 7}, {"url": ""}, {"url": None}]
ADDRESSES = [
    "invalid",
    "https://u:p@h.example/mcp",
    "https://h.example:0/{a}",
    "https://[bad",
    "https:///mcp",
]
ADDRESSES += ["//h.example/mcp", "ftp://h.example/mcp", "http://h.example/mcp", "https://h.example/mcp?key=x"]
ADDRESSES += [
    "https://bad host.example/",
    "https://a..b/",
    "https://a\t.example/",
    f"https://{'a' * 64}.example/",
]
REMOTES += [{"url": address} for address in (*ADDRESSES, f"https://user:{SECRET}/mcp")]


@pytest.mark.parametrize(
    ("change", "where"),
    [({"remotes": [REMOTE, REMOTE | odd]}, "(server.remotes.1") for odd in REMOTES]
    + [({"packages": [{"registryType": "npm", "identifier": "x"}]}, "(server.packages.0.transport: ")]
    + [({"repository": 7}, "(server.repository: "), ({"name": SECRET}, "(server.name: ")],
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


RELEASE: dict[str, Any] = {"name": "x", "version": "1.2.3"}
RELEASES: list[dict[str, Any]] = [{"version": odd} for odd in (7, "latest", SECRET)] + [
    {"name": "y"},
    {"mcpName": None},
]
RELEASES += [{"repository": 7}, {"scripts": {SECRET: 7}}, {"project_urls": {SECRET: 7}}]


@pytest.mark.parametrize("answer", [[], {}, {"name": "x"}, *(RELEASE | odd for odd in RELEASES)], ids=str)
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
async def test_unreadable_package_data_clears_the_package(
    monkeypatch: pytest.MonkeyPatch, answer: Any
) -> None:
    monkeypatch.setattr(run, "observe_container", lambda *_: pytest.fail("installed"))
    routes = registry_routes(server_json())
    routes["https://registry.npmjs.org/@example-owner/notes-mcp/"] = answer
    result = await run.run_trust(NAME, Resolver(FakeFetch(routes), REGISTRY), TrustOptions())
    assert result.card.target.package is None and result.card.verdict in {"incomplete", "do_not_install"}


@pytest.mark.parametrize("host", ["m\u00fcnchen.example", "xn--mnchen-3ya.example", "a.example.", "[::1]"])
def test_real_addresses_are_accepted(host: str) -> None:
    assert checked_url(f"https://{host}:8443/%20/\u00fc")


@pytest.mark.parametrize(
    ("odd", "reason"),
    [
        ({"version": "1.0.0\ud800"}, "metadata could not be read"),
        ({"bin": {"a\ud800": "x"}}, "metadata could not be read"),
        ({"version": SECRET}, "no exact version"),
        ({"version": "1.0.0+build.5"}, "recorder could not be started"),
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
        f'case "$1" in version) echo "1 linux/any";; run) cat {tmp_path}/meta;;'
        f" commit) echo {'a' * 64};; esac\n"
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
    + [("{}" + end, False) for end in ("/extra", "-2", ".x", "\u00e9", "%2Fx", "@x", "~x", "\\_x")],
)
def test_the_expected_name_counts_as_any_one_whole_marker(form: str, owned: bool) -> None:
    server = server_json(packages=[SOUND | {"registryType": "pypi", "version": "latest"}])
    info = {"name": "sound", "version": "1.0", "description": form.format(f"mcp-name: {NAME}")}
    routes = registry_routes(server) | {"https://pypi.org/pypi/sound/json": {"info": info}}
    resolution = Resolver(FakeFetch(routes), REGISTRY).resolve(NAME)
    assert resolution.checks[-1].status == ("pass" if owned else "fail")


DEEP: dict[str, Any] = {}
for _ in range(200_000):
    DEEP = {"a": DEEP}
URL = "https://mcp.example.com/mcp"
OFFICIAL = "io.modelcontextprotocol.registry/official"
PAGES = [{"servers": None}, {"servers": 7}, {"servers": [7]}, {"servers": [], "metadata": {"nextCursor": 7}}]
META = [None, 7, {OFFICIAL: None}, *({OFFICIAL: {"status": odd}} for odd in (7, None, "odd"))]


@pytest.mark.parametrize("target", [NAME, "npm:@example-owner/notes-mcp@1.2.3", URL])
@pytest.mark.parametrize(
    ("part", "value"),
    [("answer", value) for value in (500, "x", [], {}, DEEP, {"server": None}, *PAGES)]
    + [("title", value) for value in (7, None, "\ud800", DEEP)]
    + [("packages", None), ("name", None), *(("_meta", value) for value in META)],
)
async def test_an_answer_that_is_not_sound_ends_the_run(
    monkeypatch: pytest.MonkeyPatch, target: str, part: str, value: Any
) -> None:
    monkeypatch.setattr(run, "observe_container", lambda *_: pytest.fail("installed"))
    monkeypatch.setattr(run, "observe_remote", lambda *_, **__: pytest.fail("contacted"))
    server = {"name": "com.example/x", "remotes": [{"url": URL}]} if target == URL else server_json()
    entry = {"server": server, "_meta": value} if part == "_meta" else {"server": server | {part: value}}
    answer = value if part == "answer" else {"servers": [entry]} if target == URL else entry
    fetch = FakeFetch({f"{REGISTRY}/": answer} | registry_routes(server_json()))
    card = (await run.run_trust(target, Resolver(fetch, REGISTRY), TrustOptions())).card
    assert card.verdict == "incomplete" and card.target.checks[-1].id == "metadata.unusable"
    assert card.target.package is None and card.target.remote is None


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("odd", [None, [7], [{"url": "https://other.example.com/mcp?key={k}"}]])
def test_an_unrelated_entry_of_the_host_only_makes_the_listing_unsure(odd: Any, reverse: bool) -> None:
    names = {"com.example/x": [{"url": URL}], "com.example/other": odd}
    entries = [{"server": {"name": name, "remotes": remotes}} for name, remotes in names.items()]
    fetch = FakeFetch({f"{REGISTRY}/": {"servers": entries[::-1] if reverse else entries}})
    resolution = Resolver(fetch, REGISTRY).resolve(URL)
    assert resolution.remote is not None and resolution.server_name == "com.example/x"
    assert [c.status for c in resolution.checks if c.id == "registry.listed"] == ["unknown"]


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
