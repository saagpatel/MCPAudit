"""trust-diff runner and CLI, with fake runs: no container, no network."""

from __future__ import annotations

import json
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit.cli import main
from mcp_audit.trust import diff_cli, diff_run
from mcp_audit.trust.diff_cli import trust_diff
from mcp_audit.trust.diff_run import compare_pair, needs_account, parse_list, with_version
from mcp_audit.trust.models import Check, EnvVar, PackageRef, RemoteRef, Resolution
from mcp_audit.trust.resolve import Resolver, TargetError
from mcp_audit.trust.run import TrustOptions, TrustResult
from mcp_audit.trust.sandbox import RuntimeUnavailable
from tests.test_trust_diff import _only_startup, card
from tests.test_trust_resolve import NAME, REGISTRY, FakeFetch, registry_routes, server_json


class FakeResolver:
    def __init__(self, env: list[EnvVar] | None = None) -> None:
        self.env = env or []
        self.seen: list[str] = []

    def resolve(self, raw: str) -> Resolution:
        self.seen.append(raw)
        env = [EnvVar(name="SERVICE_API_KEY", required=True)] if "locked" in raw else self.env
        package = PackageRef(registry_type="npm", identifier="demo", env=env)
        return Resolution(input=raw, kind="npm", package=package)


def runner_for(
    files: dict[str, tuple[str, ...]], host_for_new: str | None = None
) -> Callable[[str], Awaitable[TrustResult]]:
    async def run(raw: str) -> TrustResult:
        version = raw.rsplit("@", 1)[1]
        new = version == "2.0.0"
        return TrustResult(
            card=card(version, files=files.get(version, ()), host=host_for_new if new else None), pin=None
        )

    return run


def test_with_version_per_kind() -> None:
    assert with_version("npm:@scope/pkg", "1.2.3") == "npm:@scope/pkg@1.2.3"
    assert with_version("pypi:thing", "1.0") == "pypi:thing==1.0"
    assert with_version("io.github.a/b", "2") == "io.github.a/b@2"
    for bad in ("npm:pkg@1", "https://example.com/mcp", "local:./x"):
        with pytest.raises(TargetError):
            with_version(bad, "1.0.0")


@pytest.mark.parametrize("version", ["latest", "^1.0.0", "1.x", "1", "v1.0.0", "1.0.0 || 2.0.0", ""])
def test_only_exact_versions_are_compared(version: str) -> None:
    with pytest.raises(TargetError) as caught:
        with_version("npm:demo", version)
    assert not version or version == "1" or version not in str(caught.value)


def test_trust_diff_is_not_offered_yet() -> None:
    result = CliRunner().invoke(main, ["trust-diff", "npm:demo", "1.0.0", "2.0.0"])
    assert result.exit_code == 2 and "No such command" in result.output


def _run_cli(monkeypatch: pytest.MonkeyPatch, run: object, *args: str) -> tuple[int, str]:
    monkeypatch.setattr(diff_cli, "Resolver", lambda *a: FakeResolver())
    monkeypatch.setattr(diff_run, "run_trust", run)
    monkeypatch.setattr(diff_cli, "default_fetcher", lambda url: None)
    result = CliRunner().invoke(trust_diff, [*args])
    return result.exit_code, result.output


async def _same(raw: str, resolver: object, options: object) -> TrustResult:
    return TrustResult(card=card(raw.rsplit("@", 1)[1]), pin=None)


def test_needs_account_by_flag_or_name() -> None:
    names = ["API_TOKEN", "DATABASE_URL", "SLACK_WEBHOOK_URL", "GITHUB_PAT", "DB_PASS", "DATA_DIR"]
    env = [EnvVar(name=name, required=True) for name in names]
    env += [EnvVar(name="OPTIONAL_KEY"), EnvVar(name="PLAIN", required=True, secret=True)]
    package = PackageRef(registry_type="npm", identifier="x", env=env)
    assert needs_account(package) == [
        "API_TOKEN",
        "DATABASE_URL",
        "DB_PASS",
        "GITHUB_PAT",
        "PLAIN",
        "SLACK_WEBHOOK_URL",
    ]


@pytest.mark.parametrize(("changed", "code"), [(True, 1), (False, 3)])
def test_a_list_gives_one_page_with_a_grey_row_and_no_clean_exit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, changed: bool, code: int
) -> None:
    async def run(raw: str, resolver: object, options: object) -> TrustResult:
        version = raw.rsplit("@", 1)[1]
        files = ("/data/x",) if changed and version == "2.0.0" else ()
        return TrustResult(card=card(version, files=files), pin=None)

    listing, out = tmp_path / "servers.txt", tmp_path / "out"
    listing.write_text("npm:demo 1.0.0 2.0.0\nnpm:locked 1.0.0 2.0.0\n")
    result = _run_cli(monkeypatch, run, "--list", str(listing), "--out", str(out))
    assert result[0] == code and "Not run: npm:locked" in result[1]
    page = (out / "diff.html").read_text()
    assert page.count("<h2>") == 1 and "class=grey" in page and "SERVICE_API_KEY" in page
    data = json.loads((out / "diff.json").read_text())
    assert data["not_run"][0]["target"] == "npm:locked" and len(data["diffs"]) == 1
    assert len(list(out.glob("01-*.json"))) == 4


def test_runtime_stopping_mid_list_keeps_finished_rows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    async def flaky(raw: str, resolver: object, options: object) -> TrustResult:
        if "second" in raw:
            raise RuntimeUnavailable("The docker daemon is not reachable.")
        return await _same(raw, resolver, options)

    listing, out = tmp_path / "s.txt", tmp_path / "o"
    listing.write_text("npm:first 1.0.0 2.0.0\nnpm:second 1.0.0 2.0.0\n")
    code, _ = _run_cli(monkeypatch, flaky, "--list", str(listing), "--out", str(out))
    data = json.loads((out / "diff.json").read_text())
    assert code == 3 and len(data["diffs"]) == 1 and data["not_run"][0]["target"] == "npm:second"
    assert len(list(out.glob("01-*.json"))) == 4


def test_parse_list() -> None:
    assert parse_list("# c\nnpm:a 1.0.0 2.0.0\n\npypi:b 1.0 1.1  # note\n") == [
        ("npm:a", "1.0.0", "2.0.0"),
        ("pypi:b", "1.0", "1.1"),
    ]
    with pytest.raises(TargetError, match="line 1"):
        parse_list("npm:a 1")
    with pytest.raises(TargetError):
        parse_list("# nothing")


async def test_pair_runs_each_version_twice_and_reports_two_lines() -> None:
    resolver = FakeResolver()
    outcome = await compare_pair(
        "npm:demo",
        "1.0.0",
        "2.0.0",
        resolver,  # type: ignore[arg-type]
        TrustOptions(),
        2,
        runner=runner_for({"2.0.0": ("/data/out.txt",)}, "evil.example"),
    )
    assert outcome.diff is not None
    assert [c.text for c in outcome.diff.changes] == [
        "file write: added /data/out.txt",
        "host tried: evil.example:443",
    ]
    assert outcome.diff.old.runs == 2 and outcome.diff.new.runs == 2


async def test_account_server_is_not_run() -> None:
    called: list[str] = []

    async def never(raw: str) -> TrustResult:
        called.append(raw)
        raise AssertionError("must not run")

    outcome = await compare_pair(
        "npm:demo",
        "1.0.0",
        "2.0.0",
        FakeResolver([EnvVar(name="SLACK_BOT_TOKEN", required=True)]),  # type: ignore[arg-type]
        TrustOptions(),
        2,
        runner=never,
    )
    assert outcome.diff is None and "SLACK_BOT_TOKEN" in (outcome.skipped_reason or "")
    assert called == []


def test_cli_needs_arguments() -> None:
    result = CliRunner().invoke(trust_diff, ["npm:demo"])
    assert result.exit_code == 2 and "TARGET OLD NEW" in result.output


@pytest.mark.parametrize(
    ("resolution", "reason"),
    [
        (
            Resolution(
                input="x",
                kind="registry",
                remote=RemoteRef(type="streamable-http", url="https://a.example/mcp"),
            ),
            "remote server",
        ),
        (
            Resolution(
                input="x",
                kind="npm",
                checks=[Check(id="package.exists", status="fail", summary="npm demo@9: HTTP 404.")],
            ),
            "HTTP 404",
        ),
        (
            Resolution(input="x", kind="registry", package=PackageRef(registry_type="oci", identifier="img")),
            "oci package",
        ),
        (
            Resolution(
                input="x",
                kind="registry",
                package=PackageRef(registry_type="npm", identifier="demo", transport="streamable-http"),
            ),
            "streamable-http",
        ),
    ],
)
async def test_what_cannot_run_in_a_container_is_never_started_or_contacted(
    resolution: Resolution, reason: str
) -> None:
    class Fixed:
        def resolve(self, raw: str) -> Resolution:
            return resolution

    async def never(raw: str) -> TrustResult:
        raise AssertionError("must not run")

    outcome = await compare_pair(
        "npm:demo",
        "1.0.0",
        "2.0.0",
        Fixed(),  # type: ignore[arg-type]
        TrustOptions(),
        2,
        runner=never,
    )
    assert outcome.diff is None and reason in (outcome.skipped_reason or "")


def test_two_versions_in_which_no_tool_ran_are_not_a_clean_exit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    async def bare(raw: str, resolver: object, options: object) -> TrustResult:
        return TrustResult(card=card(raw.rsplit("@", 1)[1], edit=_only_startup), pin=None)

    code, output = _run_cli(monkeypatch, bare, "npm:demo", "1.0.0", "2.0.0", "--out", str(tmp_path))
    assert code == 3 and "No tool call worked" in output


def test_an_older_page_does_not_stay_when_nothing_was_compared(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    async def down(raw: str, resolver: object, options: object) -> TrustResult:
        raise RuntimeUnavailable("The docker daemon is not reachable.")

    for name in ("diff.json", "diff.html", "mine.txt"):
        (tmp_path / name).write_text("another comparison")
    code, _ = _run_cli(monkeypatch, down, "npm:demo", "1.0.0", "2.0.0", "--out", str(tmp_path))
    assert code == 3 and [p.name for p in tmp_path.iterdir()] == ["mine.txt"]


def test_a_list_that_is_not_text_is_a_usage_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    listing = tmp_path / "s.txt"
    listing.write_bytes(b"\xff\xfe\x00")
    code, output = _run_cli(monkeypatch, None, "--list", str(listing), "--out", str(tmp_path / "o"))
    assert code == 2 and "could not be read as text" in output


def _entry_resolver(**package: object) -> Resolver:
    entry = server_json()
    entry["packages"][0].update(package)
    return Resolver(FakeFetch(registry_routes(entry)), REGISTRY)


async def _never(raw: str) -> TrustResult:
    raise AssertionError("must not run")


async def test_a_malformed_entry_is_a_grey_row_and_shows_no_credential() -> None:
    secret = "synthetic-password-1234567890"
    resolver = _entry_resolver(environmentVariables=[{"name": f"A=api_key={secret}", "isRequired": True}])
    outcome = await compare_pair(NAME, "1.2.3", "1.2.3", resolver, TrustOptions(), 2, runner=_never)
    assert outcome.diff is None and "malformed" in (outcome.skipped_reason or "")
    assert secret not in (outcome.skipped_reason or "")


async def test_an_entry_that_follows_the_newest_release_is_not_compared() -> None:
    resolver = _entry_resolver(version="latest", environmentVariables=[])
    outcome = await compare_pair(NAME, "1.2.3", "1.2.3", resolver, TrustOptions(), 2, runner=_never)
    assert outcome.diff is None and "no exact package version" in (outcome.skipped_reason or "")


@pytest.mark.skipif(sys.platform == "win32", reason="links and modes work otherwise there")
def test_files_are_private_and_go_through_no_link(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    other, out, link = tmp_path / "other.txt", tmp_path / "out", tmp_path / "link"
    other.write_text("mine")
    out.mkdir()
    (out / "diff.html").symlink_to(other)
    link.symlink_to(out)
    code, output = _run_cli(monkeypatch, _same, "npm:demo", "1.0.0", "2.0.0", "--out", str(link))
    assert code == 2 and "is a link" in output and len(list(out.iterdir())) == 1
    code, _ = _run_cli(monkeypatch, _same, "npm:demo", "1.0.0", "2.0.0", "--out", str(out))
    assert code == 0 and other.read_text() == "mine"
    assert {path.stat().st_mode & 0o777 for path in out.iterdir()} == {0o600} and len(
        list(out.iterdir())
    ) == 6


def test_an_unexpected_error_shows_no_text_from_outside(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    async def broken(raw: str, resolver: object, options: object) -> TrustResult:
        raise ConnectionError("synthetic text from a server")

    code, output = _run_cli(monkeypatch, broken, "npm:demo", "1.0.0", "2.0.0", "--out", str(tmp_path))
    assert code == 3 and "stopped unexpectedly (ConnectionError)" in output and "synthetic" not in output
