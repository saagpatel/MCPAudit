"""Stale-pin cleaning never deletes a baseline that a config still mentions or may mention."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli, pin_signing
from mcp_audit.connector import ServerConnector
from mcp_audit.models import ServerAudit, ServerConfig, ToolInfo
from mcp_audit.pinning import PinStore

VALID = {"command": "x"}
REJECTED = {"command": "x", "type": "websocket"}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A made-up home with signed pins for a configured and a removed server."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    trusted = tmp_path / "trusted.json"
    key = pin_signing.generate_keypair(tmp_path / "keys", trusted)
    monkeypatch.setattr(pin_signing, "DEFAULT_SIGNING_KEY_PATH", key.private_key_path)
    monkeypatch.setattr(pin_signing, "DEFAULT_TRUSTED_KEYS_PATH", trusted)
    store = PinStore(path=tmp_path / "pins.yaml")
    for name in ("kept", "gone"):
        store.pin_server(name, [ToolInfo(name="t")])
    _config(tmp_path, json.dumps({"mcpServers": {"kept": VALID}}))
    return tmp_path


def _config(home: Path, text: str) -> None:
    (home / ".claude.json").write_text(text)


def _pin(home: Path, *args: str) -> tuple[int, str, str]:
    result = CliRunner().invoke(cli.main, ["pin", *args, "--pin-file", str(home / "pins.yaml")])
    return result.exit_code, result.stdout, result.stderr


def _pinned(home: Path) -> set[str]:
    names = set(PinStore(path=home / "pins.yaml").pinned_servers())
    trusted = home / "trusted.json"
    assert names == {n for n in ("kept", "gone") if pin_signing.signature_required(n, trusted)}
    return names


def test_a_rejected_entry_keeps_its_pin_and_signing_expectation(home: Path) -> None:
    _config(home, json.dumps({"projects": {"/p": {"mcpServers": {"kept": REJECTED}}}}))
    code, out, err = _pin(home, "--stale", "--json")
    assert code == 0 and [s["name"] for s in json.loads(out)["stale_servers"]] == ["gone"]
    assert "'kept'" in err and "its pin is kept" in err
    code, out, _ = _pin(home, "--clear-stale", "--apply", "--json")
    assert code == 0 and json.loads(out)["removed_servers"] == ["gone"]
    assert _pinned(home) == {"kept"}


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
@pytest.mark.parametrize("action", [["--stale"], ["--clear-stale"], ["--clear-stale", "--apply"]])
def test_an_unread_config_refuses_every_stale_action(home: Path, text: str, action: list[str]) -> None:
    _config(home, text)
    for output in ([], ["--json"]):
        code, out, err = _pin(home, *action, *output)
        assert code == 1 and out == "" and "No pins were changed" in err and ".claude.json" in err
    assert _pinned(home) == {"kept", "gone"}


def test_a_config_that_cannot_be_opened_refuses(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (home / ".claude.json").unlink()
    (home / ".claude.json").symlink_to(home / "nowhere.json")
    code, _, err = _pin(home, "--clear-stale", "--apply")
    assert code == 1 and "link leads nowhere" in err
    (home / ".claude.json").unlink()
    if os.geteuid() != 0:
        (home / ".cursor").mkdir()
        (home / ".cursor").chmod(0)
        try:
            code, _, err = _pin(home, "--clear-stale", "--apply")
        finally:
            (home / ".cursor").chmod(0o700)
        assert code == 1 and "unreadable config file: PermissionError" in err and "mcp.json" in err
    if (home / ".cursor").exists():
        (home / ".cursor").rmdir()
    (home / ".cursor").symlink_to(home / "unplugged" / "cursor")
    for action in (["--stale"], ["--clear-stale"], ["--clear-stale", "--apply"]):
        code, _, err = _pin(home, *action)
        assert code == 1 and "link leads nowhere" in err and "pin --clear NAME" in err and "{}" in err
    (home / ".cursor").unlink()
    monkeypatch.setattr(Path, "cwd", lambda: (_ for _ in ()).throw(FileNotFoundError()))
    code, _, err = _pin(home, "--clear-stale", "--apply")
    assert code == 1 and "cannot be resolved" in err
    assert _pinned(home) == {"kept", "gone"}


def test_an_extra_config_counts_its_rejected_entries_too(home: Path) -> None:
    _config(home, "{}")
    extra = home / "extra.json"
    extra.write_text(json.dumps({"mcpServers": {"kept": REJECTED}}))
    code, out, _ = _pin(home, "--clear-stale", "--apply", "--json", "--config", str(extra))
    assert code == 0 and json.loads(out)["removed_servers"] == ["gone"]
    assert _pinned(home) == {"kept"}


def test_a_rejected_twin_never_lets_a_pin_be_overwritten(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def connect(self: ServerConnector, srv: ServerConfig, **_: object) -> ServerAudit:
        return ServerAudit(server=srv, connection_status="connected", tools=[ToolInfo(name="other")])

    monkeypatch.setattr(ServerConnector, "connect", connect)
    twin = {"mcpServers": {"kept": VALID}, "projects": {"/p": {"mcpServers": {"kept": REJECTED}}}}
    _config(home, json.dumps(twin))
    before = (home / "pins.yaml").read_bytes()
    for action in (["--refresh", "kept", "--apply"], ["--server", "kept"], []):
        assert "multiple discovered MCP configs" in " ".join(_pin(home, *action)[1].split())
        assert (home / "pins.yaml").read_bytes() == before


def test_pins_from_other_configs_are_named_before_they_go(home: Path) -> None:
    for action in (["--stale"], ["--clear-stale"], ["--clear-stale", "--apply"]):
        code, out, err = _pin(home, *action, "--json")
        assert code == 0 and json.loads(out)["stale_server_count"] == 1
        assert "pinned with --config FILE" in err and ".mcp.json" in err
    assert "pinned with --config FILE" not in _pin(home, "--stale")[2]


def test_clear_stale_refuses_config_only(home: Path) -> None:
    extra = home / "extra.json"
    extra.write_text(json.dumps({"mcpServers": {}}))
    for apply in ([], ["--apply"]):
        code, _, err = _pin(home, "--clear-stale", "--config", str(extra), "--config-only", *apply)
        assert code == 1 and "--clear NAME" in err and "--pin-file" in err
    assert _pinned(home) == {"kept", "gone"}
    # What the message offers instead works.
    code, out, err = _pin(home, "--clear-stale", "--config", str(extra), "--json")
    assert code == 0, err
    assert json.loads(out)["stale_server_count"] == 1


def test_cleaning_leaves_a_copy_that_restores_signed_pins(home: Path) -> None:
    pins = home / "pins.yaml"
    before = pins.read_bytes()
    copies: list[Path] = []
    for _ in range(2):
        pins.chmod(0o640)
        code, out, err = _pin(home, "--clear-stale", "--apply", "--json")
        copies.append(Path(json.loads(out)["backup_file"]))
        assert code == 0 and str(copies[-1]) in err and "To restore it: cp -p" in err
        assert copies[-1].parent == home and copies[-1].read_bytes() == before
        assert copies[-1].stat().st_mode & 0o777 == 0o640
        assert _pinned(home) == {"kept"}
        pins.write_bytes(copies[-1].read_bytes())
        restored = PinStore(path=pins)
        assert restored.baseline_trusted("gone") and restored.baseline_trusted("kept")
        assert _pinned(home) == {"kept", "gone"}
    assert len(set(copies)) == 2


def test_nothing_is_deleted_when_the_copy_fails(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(path: Path) -> Path:
        raise PermissionError

    monkeypatch.setattr("mcp_audit.pin_cli._back_up_pin_file", fail)
    code, _, err = _pin(home, "--clear-stale", "--apply")
    assert code == 1 and "No pins were changed" in err and _pinned(home) == {"kept", "gone"}


def test_a_cut_off_copy_is_removed(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def full_disk(descriptor: int) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("mcp_audit.pin_cli.os.fsync", full_disk)
    code, _, err = _pin(home, "--clear-stale", "--apply")
    assert code == 1 and "No pins were changed" in err and _pinned(home) == {"kept", "gone"}
    assert not list(home.glob("*.backup-*"))


def test_no_copy_without_a_deletion(home: Path) -> None:
    _config(home, json.dumps({"mcpServers": {"kept": VALID, "gone": VALID}}))
    code, out, _ = _pin(home, "--clear-stale", "--apply", "--json")
    assert code == 0 and json.loads(out)["backup_file"] is None and not list(home.glob("*.backup-*"))
