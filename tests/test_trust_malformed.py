"""Malformed targets, published metadata and folders: a refusal or a card, never a traceback."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from mcp_audit.trust import run
from mcp_audit.trust.cli import trust
from mcp_audit.trust.models import Observation
from mcp_audit.trust.resolve import Resolver
from mcp_audit.trust.run import TrustOptions
from mcp_audit.trust.verdict import build_card
from tests.test_trust_resolve import NAME, REGISTRY, FakeFetch, registry_routes, server_json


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


REMOTE = {"type": "streamable-http", "url": "https://mcp.example.test/mcp"}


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
