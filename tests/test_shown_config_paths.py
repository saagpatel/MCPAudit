"""A login in the folder of a config is in no output, and any other path is shown exactly."""

import asyncio
import json
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from mcp_audit.cli import main
from mcp_audit.server import _build_mcp_server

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
    "check --include-discovered --verbose --sarif 1 --sarif-profile extended",
    "check --config empty.json",
    "check --config .mcp.json --sarif 1 --sarif-profile extended",
    "scan --config {place}/.mcp.json",
    "scan --config {place}/.mcp.json --config-only --skip-connect --override-config /dev/null",
    "scan --skip-connect --sarif 1 --sarif-profile extended",
    "watch --skip-connect --json 1 --sarif 2",
    "serve",
]


@pytest.mark.parametrize("command", OUTPUTS)
@pytest.mark.parametrize(
    "folder,exact",
    [
        ("me:made-up'password@host", False),
        ("me%3Amade-up'password@host", False),
        ("login:@host", False),
        ("a@b", True),
        ("10:30/a@b", True),
        ("build:debug/packages/@scope", True),
    ],
)
def test_only_a_login_is_left_out_of_a_shown_config_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, folder: str, exact: bool
) -> None:
    async def awatch(*_: str, **__: object) -> AsyncIterator[object]:
        if not seen:
            seen.append(config.write_text(json.dumps({**SERVER, "projects": {str(place): SERVER, **others}})))
            yield set()

    seen: list[int] = []
    place = tmp_path / folder
    others = {f"/{'d/' * 600}{folder}": SERVER, f"C:\\work\\{folder}": SERVER}
    if not exact:
        others["me:made/up-password@host"] = SERVER  # no path, so rather a mistyped address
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
    # The change lines of watch follow the stricter rule for messages.
    assert ("<redacted>@" in text) <= (not exact or command.startswith("watch"))
    if "--config" not in command or "{place}" in command:
        name = ".mcp.json" if "{place}" in command else ".vscode/mcp.json"
        assert f"{tmp_path}/{folder if exact else '<redacted>@host'}/{name}" in text
    if command == "serve":
        windows = "C:\\work\\" + (folder if exact else "<redacted>@host")
        assert windows in [audit["server"]["project_path"] for audit in json.loads(text)["audits"]]
    refused = CliRunner().invoke(main, ["check", "--include-discovered", "--output-json", ".mcp.json"])
    assert refused.exit_code == 2 and json.loads((place / ".mcp.json").read_text()) == SERVER


@pytest.mark.parametrize("key", [":e@", ":@", "a:@", "x:y@z", ":" * 200_000 + "@", ":" * 200_000])
def test_a_project_key_changes_nothing_else_in_a_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    server = {"mcpServers": {"s": {"command": "x:y@z", "args": ["x:y@z", "npx", "-y", "a:@ :e@"]}}}

    def report(name: str, others: int) -> str:
        projects = {name: server, **{f":{number}@": server for number in range(others)}}
        (tmp_path / ".claude.json").write_text(json.dumps({"projects": projects}))
        answer = asyncio.run(_build_mcp_server().call_tool("scan_mcp_servers", {}))
        found = json.loads(answer.content[0].text)
        for audit in found["audits"]:
            del audit["server"]["project_path"], audit["server"]["config_pointer"]
        return json.dumps({k: v for k, v in found.items() if not k.startswith("scan_")})

    assert report(key, 300) == report("/harmless", 300)
