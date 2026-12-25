"""A login in the folder of a config is in no output, and any other path is shown exactly."""

import asyncio
import json
import ntpath
import re
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from mcp_audit import redaction
from mcp_audit.cli import main
from mcp_audit.engine import ScanOptions, run_scan
from mcp_audit.sarif import SarifGenerator
from mcp_audit.server import _build_mcp_server
from tests.conftest import make_server_config

SERVER = {"mcpServers": {"s": {"command": "sh", "args": ["-c", "x"]}}}
# Each digit is a report file. "serve" stands for the answer of its scan tool.
OUTPUTS = [
    "discover",
    "inspect --include-discovered",
    "inspect --include-discovered --json --output-json 1",
    "inspect --config .mcp.json",
    f"inspect --config {'s' * 40}://host/x?key=made-up-password",
    "check --include-discovered --details",
    "check --include-discovered --json --output-json 1 --sarif 2 --html 3",
    "check --config empty.json",
    "check --config .mcp.json --sarif 1 --sarif-profile extended",
    "scan --config {place}/.mcp.json",
    "scan --config {place}/.mcp.json --config-only --skip-connect --override-config /dev/null",
    "scan --skip-connect --sarif 1 --sarif-profile extended",
    "watch --skip-connect --json 1 --sarif 2",
    "serve",
]


KEYS = """me%3Amade/up-password@host
me:made/up-password@host/work:/dir
me:up@password2token=abc@host/x
https://host/x?key=abc:def@made-up-password
/team@work/me:made-up-password-token=x@host
/token=t xyz/me:made-up-password-token=x@host/x""".splitlines()
LOGINS = ["me:made-up'password@host", "me%3Amade-up'password@host", "login:@host", "token=a:b@password"]


@pytest.mark.parametrize("command", OUTPUTS)
@pytest.mark.parametrize("folder", [*LOGINS, "a@b", "10:30/a@b", "build:debug/packages/@scope"])
def test_only_a_login_is_left_out_of_a_shown_config_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, folder: str
) -> None:
    async def awatch(*_: str, **__: object) -> AsyncIterator[object]:
        if not seen:
            seen.append(config.write_text(json.dumps({**SERVER, "projects": {str(place): SERVER, **others}})))
            yield set()

    seen: list[int] = []
    place = tmp_path / folder
    exact = folder not in LOGINS
    shown_folder = folder if exact else "<redacted>@host"
    others = {f"/{'d/' * 600}{folder}": SERVER, f"C:\\work\\{folder}": SERVER}
    if not exact:
        others |= dict.fromkeys(KEYS, SERVER)
    (place / ".vscode").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(place))
    monkeypatch.chdir(place)
    monkeypatch.setitem(sys.modules, "watchfiles", SimpleNamespace(awatch=awatch))
    config = place / ".claude.json"
    config.write_text(json.dumps({**SERVER, "projects": others}))
    (place / ".mcp.json").write_text(json.dumps(SERVER))
    (place / ".vscode" / "mcp.json").write_text("{broken")
    (place / "empty.json").write_text("{}")
    (place / ".cursor").symlink_to(place / "unplugged")
    (place / ".codeium").touch()
    if command == "serve":
        answer = asyncio.run(_build_mcp_server().call_tool("scan_mcp_servers", {}))
        shown = [answer.content[0].text]
    else:
        result = CliRunner().invoke(main, command.format(place=place).split(), env={"COLUMNS": "999"})
        assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
        shown = [result.output, *(path.read_text() for path in place.glob("[0-9]"))]
        assert len(shown) == 1 + sum(map(str.isdigit, command))
    assert "password" not in "".join(shown)
    text = "".join(shown).replace("\n", "")
    if exact and not command.startswith("watch"):  # its change lines and all pointers have a stricter rule
        assert "<redacted>@" not in re.sub('"config_pointer": "[^"]*"', "", text)
    # The old scan command never prints a value with a token.
    if "--config" not in command or ("{place}" in command and "token" not in folder):
        name = ".mcp.json" if "{place}" in command else ".vscode/mcp.json"
        # The general redaction hides a token up to the end of the path.
        assert f"{tmp_path}/" + ("<redacted>" if "token" in folder else f"{shown_folder}/{name}") in text
    if command == "serve" and "token" not in folder:
        assert json.dumps(f"C:\\work\\{shown_folder}") in text
    refused = CliRunner().invoke(main, ["check", "--include-discovered", "--output-json", ".mcp.json"])
    assert refused.exit_code == 2 and json.loads((place / ".mcp.json").read_text()) == SERVER


@pytest.mark.parametrize("key", [":e@", ":@", "a:@", "x:y@z", ":" * 200_000 + "@", ":" * 200_000])
def test_a_project_key_changes_nothing_else_in_a_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    server = {"mcpServers": {"s": {"command": "x:y@z", "args": ["x:y@z", "npx", "-y", "a:@ :e@"]}}}

    def report(name: str) -> str:
        projects = {name: server, **{f":{number}@": server for number in range(300)}}
        (tmp_path / ".claude.json").write_text(json.dumps({"projects": projects}))
        answer = asyncio.run(_build_mcp_server().call_tool("scan_mcp_servers", {}))
        found = json.loads(answer.content[0].text)
        for audit in found["audits"]:
            del audit["server"]["project_path"], audit["server"]["config_pointer"]
        return json.dumps({k: v for k, v in found.items() if not k.startswith("scan_")})

    assert report(key) == report("/harmless")


def test_windows_paths_follow_the_windows_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(redaction, "_WINDOWS", True)
    monkeypatch.setattr("os.path.lexists", lambda _: True)
    monkeypatch.setattr("os.path.splitdrive", ntpath.splitdrive)
    share, relative = r"\\server\user%3Apw@host\c.json", r"work%3Adebug\packages\@scope\c.json"
    assert redaction.report_path(share) == r"\\server\<redacted>@host\c.json"
    assert redaction.report_path(relative) == relative
    assert "pw" not in redaction.one_line_path(share)


def test_a_sarif_result_names_only_its_own_config() -> None:
    servers = [
        make_server_config(name=command, command=command, args=["-c", "x"]) for command in ("sh", "node")
    ]
    for server, login in zip(servers, ("a:pw-one", "b:pw-two"), strict=True):
        server.config_path = f"/repo/{login}@host/config.json"
    report = asyncio.run(run_scan(ScanOptions(skip_connect=True), servers=servers))
    for sarif in (
        SarifGenerator().generate(report, profile="extended"),
        SarifGenerator().generate(report.redacted(), profile="extended", scanned=report),
    ):
        (found,) = (r for r in sarif["runs"][0]["results"] if "SHELL-WRAPPER" in r["ruleId"])
        assert [source["identity"][-3:] for source in found["properties"]["config_sources"]] == [":sh"]
        assert not re.search("pw-(one|two)", json.dumps(sarif))
