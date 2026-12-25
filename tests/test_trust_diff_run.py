"""trust-diff runner and CLI, with fake runs: no container, no network."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit.cli import main
from mcp_audit.trust import diff_cli, diff_run
from mcp_audit.trust.diff_run import compare_pair, needs_account, parse_list, with_version
from mcp_audit.trust.models import EnvVar, PackageRef, Resolution
from mcp_audit.trust.resolve import TargetError
from mcp_audit.trust.run import TrustOptions, TrustResult
from tests.test_trust_diff import card


class FakeResolver:
    def __init__(self, env: list[EnvVar] | None = None) -> None:
        self.env = env or []
        self.seen: list[str] = []

    def resolve(self, raw: str) -> Resolution:
        self.seen.append(raw)
        package = PackageRef(registry_type="npm", identifier="demo", env=self.env)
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
            with_version(bad, "1")


def test_needs_account_by_flag_or_name() -> None:
    package = PackageRef(
        registry_type="npm",
        identifier="x",
        env=[
            EnvVar(name="API_TOKEN", required=True),
            EnvVar(name="DATA_DIR", required=True),
            EnvVar(name="OPTIONAL_KEY", required=False),
            EnvVar(name="PLAIN", required=True, secret=True),
        ],
    )
    assert needs_account(package) == ["API_TOKEN", "PLAIN"]


def test_parse_list() -> None:
    assert parse_list("# c\nnpm:a 1 2\n\npypi:b 1.0 1.1  # note\n") == [
        ("npm:a", "1", "2"),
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
        "1",
        "2",
        FakeResolver([EnvVar(name="SLACK_BOT_TOKEN", required=True)]),  # type: ignore[arg-type]
        TrustOptions(),
        2,
        runner=never,
    )
    assert outcome.diff is None and "SLACK_BOT_TOKEN" in (outcome.skipped_reason or "")
    assert called == []


def test_cli_list_writes_one_page_with_a_grey_row(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    class Resolver(FakeResolver):
        def __init__(self, *args: object) -> None:
            super().__init__()

        def resolve(self, raw: str) -> Resolution:
            res = super().resolve(raw)
            if "locked" in raw and res.package:
                res.package.env = [EnvVar(name="SERVICE_API_KEY", required=True)]
            return res

    async def fake_run(raw: str, resolver: object, options: object) -> TrustResult:
        version = raw.rsplit("@", 1)[1]
        return TrustResult(card=card(version, files=("/data/x",) if version == "2" else ()), pin=None)

    monkeypatch.setattr(diff_cli, "Resolver", Resolver)
    monkeypatch.setattr(diff_run, "run_trust", fake_run)
    monkeypatch.setattr(diff_cli, "default_fetcher", lambda url: None)
    listing = tmp_path / "servers.txt"
    listing.write_text("npm:demo 1 2\nnpm:locked 1 2\n")
    out = tmp_path / "out"
    result = CliRunner().invoke(main, ["trust-diff", "--list", str(listing), "--out", str(out)])
    assert result.exit_code == 1, result.output  # one server changed; the other was not run
    page = (out / "diff.html").read_text()
    assert page.count("<h2>") == 1 and "class=grey" in page and "SERVICE_API_KEY" in page
    assert "not proof of safety" in page
    data = json.loads((out / "diff.json").read_text())
    assert data["not_run"][0]["target"] == "npm:locked" and len(data["diffs"]) == 1
    assert len(list((out / "runs").iterdir())) == 4


def test_cli_needs_arguments() -> None:
    result = CliRunner().invoke(main, ["trust-diff", "npm:demo"])
    assert result.exit_code == 2 and "TARGET OLD NEW" in result.output


def test_clean_server_plus_a_server_not_run_is_not_a_clean_exit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class Resolver(FakeResolver):
        def __init__(self, *args: object) -> None:
            super().__init__()

        def resolve(self, raw: str) -> Resolution:
            res = super().resolve(raw)
            if "locked" in raw and res.package:
                res.package.env = [EnvVar(name="SERVICE_API_KEY", required=True)]
            return res

    async def same(raw: str, resolver: object, options: object) -> TrustResult:
        return TrustResult(card=card(raw.rsplit("@", 1)[1]), pin=None)

    monkeypatch.setattr(diff_cli, "Resolver", Resolver)
    monkeypatch.setattr(diff_run, "run_trust", same)
    monkeypatch.setattr(diff_cli, "default_fetcher", lambda url: None)
    listing = tmp_path / "s.txt"
    listing.write_text("npm:demo 1 2\nnpm:locked 1 2\n")
    result = CliRunner().invoke(main, ["trust-diff", "--list", str(listing), "--out", str(tmp_path / "o")])
    assert result.exit_code == 3 and "Not run: npm:locked" in result.output


def test_runtime_stopping_mid_list_keeps_finished_rows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from mcp_audit.trust.sandbox import RuntimeUnavailable

    calls: list[str] = []

    async def flaky(raw: str, resolver: object, options: object) -> TrustResult:
        calls.append(raw)
        if "second" in raw:
            raise RuntimeUnavailable("The docker daemon is not reachable.")
        return TrustResult(card=card(raw.rsplit("@", 1)[1]), pin=None)

    monkeypatch.setattr(diff_cli, "Resolver", lambda *a: FakeResolver())
    monkeypatch.setattr(diff_run, "run_trust", flaky)
    monkeypatch.setattr(diff_cli, "default_fetcher", lambda url: None)
    listing = tmp_path / "s.txt"
    listing.write_text("npm:first 1 2\nnpm:second 1 2\n")
    out = tmp_path / "o"
    result = CliRunner().invoke(main, ["trust-diff", "--list", str(listing), "--out", str(out)])
    assert result.exit_code == 3
    data = json.loads((out / "diff.json").read_text())
    assert len(data["diffs"]) == 1 and data["not_run"][0]["target"] == "npm:second"
    names = sorted(p.name for p in (out / "runs").iterdir())
    assert names[0].startswith("01-") and len(names) == 4


def test_account_check_sees_more_credential_names() -> None:
    names = ["DATABASE_URL", "SLACK_WEBHOOK_URL", "GITHUB_PAT", "DATA_DIR"]
    package = PackageRef(
        registry_type="npm", identifier="x", env=[EnvVar(name=n, required=True) for n in names]
    )
    assert needs_account(package) == ["DATABASE_URL", "GITHUB_PAT", "SLACK_WEBHOOK_URL"]
