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


@pytest.mark.parametrize("payload", [b"", b"// none\n/* still none */\n", b"\xef\xbb\xbf", b"\r\n"])
def test_empty_vscode_settings_count_as_no_servers(home: Path, payload: bytes) -> None:
    _vscode_settings(home).write_bytes(payload)
    assert _pin(home, "--stale")[0] == 0
    assert _pin(home)[0] == 0


def test_vscode_settings_comment_without_an_end_refuses(home: Path) -> None:
    _vscode_settings(home).write_text("/* not closed")
    assert "settings.json" in _refused(home)


@pytest.mark.parametrize("payload", [b"", b"// none\n/* still none */\n", b"\xef\xbb\xbf", b"\r\n"])
def test_same_empty_text_in_another_client_is_refused(home: Path, payload: bytes) -> None:
    folder = home / ".cursor"
    folder.mkdir()
    (folder / "mcp.json").write_bytes(payload)
    _refused(home)
