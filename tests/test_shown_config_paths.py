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
    "check --include-discovered --details",
    "check --include-discovered --json --output-json 1 --sarif 2 --html 3",
    "check --include-discovered --verbose --sarif 1 --sarif-profile extended",
    "check --config empty.json",
    "scan --skip-connect --sarif 1 --sarif-profile extended",
    "watch --skip-connect --json 1 --sarif 2",
    "serve",
]


@pytest.mark.parametrize("command", OUTPUTS)
@pytest.mark.parametrize("folder", ["me:made-up'password@host", "me%3Amade-up'password@host", "a@b"])
def test_only_a_login_is_left_out_of_a_shown_config_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, folder: str
) -> None:
    async def awatch(*_: str, **__: object) -> AsyncIterator[object]:
        if not seen:
            seen.append(config.write_text(json.dumps({**SERVER, "projects": {str(place): SERVER}})))
            yield set()

    seen: list[int] = []
    place = tmp_path / folder
    (place / ".vscode").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(place))
    monkeypatch.chdir(place)
    monkeypatch.setitem(sys.modules, "watchfiles", SimpleNamespace(awatch=awatch))
    config = place / ".claude.json"
    config.write_text(json.dumps(SERVER))
    (place / ".mcp.json").write_text(json.dumps(SERVER))
    (place / ".vscode" / "mcp.json").write_text("{broken")
    (place / "empty.json").write_text("{}")
    (place / ".cursor").symlink_to(place / "unplugged")
    (place / ".codeium").touch()
    if command == "serve":
        answer = asyncio.run(_build_mcp_server().call_tool("scan_mcp_servers", {}))
        shown = [answer.content[0].text]
    else:
        result = CliRunner().invoke(main, command.split(), env={"COLUMNS": "999"})
        assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
        shown = [result.output, *(path.read_text() for path in place.glob("[0-9]"))]
        assert len(shown) == 1 + sum(map(str.isdigit, command))
    assert "password" not in "".join(shown)
    if folder == "a@b":
        text = "".join(shown).replace("\n", "")
        assert "<redacted>@" not in text
        assert "--config" in command or f"{place}/.vscode/mcp.json" in text
    refused = CliRunner().invoke(main, ["check", "--include-discovered", "--output-json", ".mcp.json"])
    assert refused.exit_code == 2 and json.loads((place / ".mcp.json").read_text()) == SERVER
