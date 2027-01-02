"""Close relatives of faults fixed in 4.1.1, each tried again on every run.

All values are made up. ``secret_shapes.json`` holds each fake in two halves.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from mcp_audit.cli import main
from mcp_audit.pkgverify import resolve_package_refs, runner_source
from mcp_audit.redaction import redact_text
from tests.conftest import make_server_config

KEY = "Zq7" + "madeUp9Kx2pLm4Rt8"
WORD = "made-up-value"
URL = "https://host.invalid/mcp"
SHAPES = json.loads(Path(__file__).with_name("secret_shapes.json").read_text())["shapes"]
# Not recognized in free text: no shape (unknown-option), and key files (a rule for them was
# left out, because a mention of a key header must not hide what follows it).
NOT_COVERED = {"unknown-option", "ssh-mldsa44", "ssh-mldsa87"}


def _shown(text: str, secret: str) -> bool:
    # A table cell folds at 45 characters with other cells between the halves: look for any piece.
    return any(secret[i : i + 6] in text for i in range(len(secret) - 5))


@pytest.mark.parametrize(
    "server",
    [
        {"url": f"{URL}?token={KEY}"},
        {"url": f"https://u:{KEY}@host.invalid/mcp"},
        {"url": f"https://{KEY}@host.invalid/mcp"},
        {"url": f"{URL}?key={KEY}"},
        {"url": f"{URL}?sig={KEY}"},
        {"url": f"{URL}?code={KEY}"},
        {"url": f"{URL}?s={KEY}"},
        {"url": f"{URL}#access_token={KEY}"},
        {"url": f"{URL}#{KEY}"},
        {"url": f"u:{KEY}@host.invalid/mcp"},
        {"command": f"{URL}?token={KEY}"},
        {"command": f"npx -y pkg --token {KEY}"},
        {"command": f"https://u:{KEY}@host.invalid/mcp"},
        {"command": f"API_KEY={KEY} npx pkg"},
    ],
)
def test_discover_shows_no_secret_of_an_address_or_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, server: dict[str, str]
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # what Windows reads
    monkeypatch.chdir(tmp_path)
    entry = {"type": "http", **server} if "url" in server else server
    (tmp_path / ".claude.json").write_text(json.dumps({"mcpServers": {"a": entry}}))
    for extra in ([], ["--verbose"]):
        table = CliRunner().invoke(main, ["discover", *extra], env={"COLUMNS": "250"})
        assert table.exit_code == 0 and "(1 total)" in table.output, table.output
        assert not _shown(table.output, KEY)


@pytest.mark.parametrize(
    "flag", ["--unknown", "--api-key=", "--token=", "-password=", "-client-secret=", "--no-api-key="]
)
@pytest.mark.parametrize("command", ["npx", "uvx"])
def test_no_source_or_registry_ref_is_taken_after_an_unknown_option(command: str, flag: str) -> None:
    args = [flag, WORD, "pkg@1.2.3"]
    assert runner_source(command, args) == (None, True)
    assert resolve_package_refs(make_server_config(command=command, args=args)) == []


@pytest.mark.parametrize("args", [["--secretz=", WORD, "run", "img"], ["run", "-ite", f"K={WORD}", "img"]])
def test_no_docker_source_is_taken_after_an_unknown_option(args: list[str]) -> None:
    assert runner_source("docker", args) == (None, True)


@pytest.mark.parametrize(
    "source",
    [
        f"git+https://x:{KEY}@host.invalid/o/r",
        f"https://host.invalid/p.whl?token={KEY}",
        f"https://host.invalid/p.whl?sv=2&sig={KEY}",
        f"git+ssh://x:{KEY}@host.invalid/o/r.git",
    ],
)
def test_an_address_as_package_source_is_shown_without_its_secret(source: str) -> None:
    assert not _shown(redact_text(source), KEY)


@pytest.mark.parametrize(
    "shape", [s for s in SHAPES if s["kind"] not in NOT_COVERED], ids=lambda s: s["kind"]
)
def test_a_made_up_secret_is_hidden(shape: dict[str, Any]) -> None:
    secret = "".join(shape["halves"])
    planted = secret
    if at := shape.get("colour_at"):
        planted = f"{secret[:at]}\x1b[31m{secret[at : at + 6]}\x1b[0m{secret[at + 6 :]}"
    shown = redact_text(str(shape["around"]).replace("{s}", planted))
    assert secret[-24:] not in shown and secret[-10:] not in shown
    if shape["kind"] == "github-app":
        assert "ghs_123456_" not in shown  # the whole token, not only its last part


# The one address with an ordinary query is left out: every query value is hidden by design.
@pytest.mark.parametrize(
    "shape", [s for s in SHAPES if s["kind"] != "address-query"], ids=lambda s: s["kind"]
)
def test_an_innocent_look_alike_stays_as_it_is(shape: dict[str, str]) -> None:
    assert redact_text(shape["innocent"]) == shape["innocent"]


def test_an_explicit_npm_package_still_counts_after_an_unsure_word() -> None:
    args = ["exec", "cli@2.0.0", "--token=", WORD, "--package=real@1.0.0"]
    refs = resolve_package_refs(make_server_config(command="npm", args=args))
    assert [(r.name, r.version) for r in refs] == [("real", "1.0.0")]


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("npx", ["--registry=", WORD + "@1.2.3", "pkg"]),
        ("uvx", ["--index-url=", WORD + "==1", "pkg"]),
        ("npm", ["exec", "--registry=", WORD + "@1.2.3", "pkg"]),
        ("npm", ["exec", "--token=", WORD + "@1.2.3"]),
    ],
)
def test_no_registry_ref_is_taken_after_an_empty_option_the_parser_knows(
    command: str, args: list[str]
) -> None:
    assert resolve_package_refs(make_server_config(command=command, args=args)) == []


def test_no_docker_source_is_taken_after_an_empty_env_option() -> None:
    assert runner_source("docker", ["run", "--env=", f"K={WORD}", "img"]) == (None, True)
