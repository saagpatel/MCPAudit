"""No pin is written, listed as stale or deleted on the word of configs that were not all read."""

from __future__ import annotations

import json
import platform
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from mcp_audit import cli, pin_signing
from mcp_audit.connector import ServerConnector
from mcp_audit.discovery import discover_all_configs
from mcp_audit.models import ServerAudit, ServerConfig, ToolInfo
from mcp_audit.pinning import PinStore

VALID = {"command": "x"}
REJECTED = {"command": "x", "type": "websocket"}
REFUSED = [
    [],
    ["--server", "kept"],
    ["--refresh", "kept"],
    ["--refresh", "kept", "--apply", "--json"],
    ["--stale"],
    ["--clear-stale", "--json"],
    ["--clear-stale", "--apply"],
]


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A made-up home with signed pins for a configured and a removed server."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    trusted = tmp_path / "trusted.json"
    key = pin_signing.generate_keypair(tmp_path / "keys", trusted)
    monkeypatch.setattr(pin_signing, "DEFAULT_SIGNING_KEY_PATH", key.private_key_path)
    monkeypatch.setattr(pin_signing, "DEFAULT_TRUSTED_KEYS_PATH", trusted)
    for name in ("kept", "gone"):
        PinStore(path=tmp_path / "pins.yaml").pin_server(name, [ToolInfo(name="t")])
    _config(tmp_path, json.dumps({"mcpServers": {"kept": VALID}}))

    async def connect(self: ServerConnector, srv: ServerConfig, **_: object) -> ServerAudit:
        (tmp_path / "connected").touch()
        return ServerAudit(server=srv, connection_status="connected", tools=[ToolInfo(name="other")])

    monkeypatch.setattr(ServerConnector, "connect", connect)
    return tmp_path


def _config(home: Path, text: str) -> None:
    (home / ".claude.json").write_text(text)


def _pin(home: Path, *args: str) -> tuple[int, str, str]:
    result = CliRunner().invoke(cli.main, ["pin", *args, "--pin-file", str(home / "pins.yaml")])
    return result.exit_code, " ".join(result.stdout.split()), result.stderr


def _refused(home: Path, *action: str) -> str:
    before = (home / "pins.yaml").read_bytes()
    code, out, err = _pin(home, *action)
    assert code == 1 and not out and "No pins were changed" in err
    assert "delete" not in err and "hold {}" not in err
    assert (home / "pins.yaml").read_bytes() == before
    assert not (home / "connected").exists(), "it connected to a server before it refused"
    assert not any(option in err for option in ("--config-only", "--pin-file"))
    return err


@pytest.mark.parametrize(
    "text",
    [
        "{broken",
        "",
        "[]",
        '{"mcpServers": []}',
        '{"projects": {"/p": 5, "/q": {"mcpServers": {"kept": {"command": "x"}}}}}',
        '{"mcpServers": {"kept": {"command": "x"}}, "mcpServers": {}}',
    ],
)
@pytest.mark.parametrize("action", REFUSED)
def test_an_unread_config_refuses(home: Path, text: str, action: list[str]) -> None:
    _config(home, text)
    assert ".claude.json" in _refused(home, *action)
    assert _pin(home, "--status")[0] == 0 and _pin(home, "--clear", "gone")[0] == 0
    assert PinStore(path=home / "pins.yaml").pinned_servers() == ["kept"]
    assert not pin_signing.signature_required("gone", home / "trusted.json")
    _config(home, json.dumps({"mcpServers": {"kept": VALID}}))
    assert _pin(home, *action)[0] == 0


@pytest.mark.parametrize("action", REFUSED)
def test_a_dead_link_refuses(home: Path, action: list[str]) -> None:
    (home / ".cursor").symlink_to(home / "unplugged")
    assert "leads nowhere" in _refused(home, *action)


@pytest.mark.parametrize("action", REFUSED)
def test_an_extra_config_must_be_readable_too(home: Path, action: list[str]) -> None:
    extra = home / "extra.json"
    assert "not found" in _refused(home, *action, "--config", str(extra))
    extra.write_text('{"token": "made-up-password"')
    assert "made-up-password" not in _refused(home, *action, "--config", str(extra))


OUTSIDE = {
    "settings.json": '{"editor.fontSize": 12, "mcp": {"inputs": [], "inputs": []}, "editor.fontSize": 13}',
    ".vscode/mcp.json": '{"servers": {}, "inputs": [{"id": 1, "id": 2}]}',
    ".claude.json": '{"tips": 1, "tips": 2, "projects": {"/p": {"history": 1, "history": 2}}, '
    '"mcpServers": {"kept": {"command": "x"}}}',
    ".cursor/mcp.json": '{"servers": 1, "servers": 2, "mcpServers": {}}',
}
INSIDE = {
    "settings.json": '{"mcp": {"servers": {}}, "mcp": {}}',
    ".vscode/mcp.json": '{"servers": {"a": {"command": "x", "env": {"K": "1", "K": "2"}}}}',
    ".claude.json": '{"projects": {"/p": {"mcpServers": {"kept": {"command": "y"}}}, "/p": {}}}',
    ".cursor/mcp.json": '{"mcpServers": {"a": {"command": "x"}, "a": {"command": "y"}}}',
}


@pytest.mark.parametrize("inside", [False, True])
@pytest.mark.parametrize("file", OUTSIDE)
def test_only_a_key_repeated_in_a_server_map_or_on_its_way_refuses(
    home: Path, file: str, inside: bool
) -> None:
    path = _vscode_settings(home) if file == "settings.json" else home / file
    path.parent.mkdir(exist_ok=True)
    path.write_text((INSIDE if inside else OUTSIDE)[file])
    for action in REFUSED:
        if inside:
            assert path.name in _refused(home, *action)
        else:
            assert _pin(home, *action)[0] == 0


def test_an_empty_config_is_read_once_it_holds_what_the_message_says(home: Path) -> None:
    _config(home, "")
    said = '{"mcpServers": {}}'
    assert said in _refused(home)
    _config(home, said)
    assert _pin(home)[0] == 0
    _config(home, "{broken")
    assert said not in _refused(home), "a config with contents must not be replaced"


def test_an_empty_config_option_is_not_no_option(home: Path) -> None:
    before = (home / "pins.yaml").read_bytes()
    code, _, err = _pin(home, "--clear-stale", "--apply", "--config", "")
    assert code == 2 and "--config needs a path" in err and (home / "pins.yaml").read_bytes() == before


@pytest.mark.parametrize(
    ("other", "same"),
    [({}, True), ({"type": "stdio", "args": []}, True), ({"env": {"K": "2"}}, False), ({"cwd": "/p"}, False)],
)
def test_one_definition_in_two_maps_of_one_file_is_one_server(
    home: Path, other: dict[str, object], same: bool
) -> None:
    (home / ".vscode").mkdir()
    entry = {"command": "x", "env": {"K": "1"}}
    maps = {"mcpServers": {"twice": entry}, "servers": {"twice": entry | other}}
    (home / ".vscode" / "mcp.json").write_text(json.dumps(maps))
    code, out, _ = _pin(home)
    assert code == 0 and ("multiple discovered MCP configs" in out) is not same
    assert ("twice" in PinStore(path=home / "pins.yaml").pinned_servers()) is same


@pytest.mark.parametrize("extra", [False, True])
def test_a_rejected_entry_takes_out_only_its_own_name(home: Path, extra: bool) -> None:
    text = json.dumps({"mcpServers": {"kept": REJECTED, "new": VALID}})
    target = home / "extra.json" if extra else home / ".cursor" / "mcp.json"
    target.parent.mkdir(exist_ok=True)
    target.write_text(text)
    option = ["--config", str(home / "extra.json")] if extra else []
    before = yaml.safe_load((home / "pins.yaml").read_text())["servers"]
    for action in (["--refresh", "kept", "--apply"], ["--server", "kept"], []):
        assert "multiple discovered MCP configs" in _pin(home, *action, *option)[1]
    after = yaml.safe_load((home / "pins.yaml").read_text())["servers"]
    assert after.pop("new") and after == before
    _config(home, "{}")
    stale = json.loads(_pin(home, "--stale", "--json", *option)[1])["stale_servers"]
    assert [entry["name"] for entry in stale] == ["gone"]


def test_clear_stale_removes_what_it_listed_and_nothing_else(home: Path) -> None:
    before = (home / "pins.yaml").read_bytes()
    listed = json.loads(_pin(home, "--clear-stale", "--json")[1])
    assert listed["applied"] is False and [entry["name"] for entry in listed["stale_servers"]] == ["gone"]
    assert (home / "pins.yaml").read_bytes() == before
    code, out, _ = _pin(home, "--clear-stale", "--apply", "--json")
    assert code == 0 and json.loads(out)["removed_servers"] == ["gone"]
    store = PinStore(path=home / "pins.yaml")
    assert store.pinned_servers() == ["kept"] and store.baseline_trusted("kept")


def test_clear_stale_judges_by_one_reading_of_the_configs(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A config that is unreadable for that one reading is enough, whatever it is before and after."""
    readings: list[int] = []

    def read(*args: object, **kwargs: object) -> list[ServerConfig]:
        readings.append(1)
        good = (home / ".claude.json").read_text()
        _config(home, "{broken")
        try:
            return discover_all_configs(*args, **kwargs)  # type: ignore[arg-type]
        finally:
            _config(home, good)

    monkeypatch.setattr("mcp_audit.pin_cli.discover_all_configs", read)
    _refused(home, "--clear-stale", "--apply")
    assert len(readings) == 1


def _vscode_settings(home: Path) -> Path:
    folder = (
        home / "Library" / "Application Support" / "Code" / "User"
        if platform.system() == "Darwin"
        else home / ".config" / "Code" / "User"
    )
    folder.mkdir(parents=True)
    return folder / "settings.json"


@pytest.mark.parametrize("text", ["", "\ufeff", "\r\n", "// none", '{"mcp": null, "servers": null}'])
def test_vscode_settings_without_servers_remove_no_more_than_before(home: Path, text: str) -> None:
    _vscode_settings(home).write_text(text)
    assert _pin(home)[0] == 0
    code, out, _ = _pin(home, "--clear-stale", "--apply", "--json")
    assert code == 0 and json.loads(out)["removed_servers"] == ["gone"]


def test_broken_vscode_settings_refuse_and_name_the_line(home: Path) -> None:
    settings = _vscode_settings(home)
    settings.write_text('{\n  // size\n  "editor.fontSize": 12\n  "mcp": {}\n}')
    err = _refused(home)
    assert "settings.json" in err and "in line 4" in err and "editor" not in err
    settings.write_text("/* not closed")
    assert "settings.json" in _refused(home)


@pytest.mark.parametrize("text", ["", "\ufeff", "\r\n"])
def test_an_empty_config_of_another_client_is_refused(home: Path, text: str) -> None:
    (home / ".cursor").mkdir()
    (home / ".cursor" / "mcp.json").write_text(text)
    assert "empty config file" in _refused(home)
