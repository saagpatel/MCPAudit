"""Listing stale pins never deletes one or lists one a config mentions; --clear removes exactly one."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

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
@pytest.mark.parametrize("action", [["--stale"], ["--clear-stale"]])
def test_an_unread_config_refuses_every_stale_action(home: Path, text: str, action: list[str]) -> None:
    _config(home, text)
    for output in ([], ["--json"]):
        code, out, err = _pin(home, *action, *output)
        assert code == 1 and out == "" and "No pins were changed" in err and ".claude.json" in err
    assert _pinned(home) == {"kept", "gone"}


def test_a_config_that_cannot_be_opened_refuses(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (home / ".claude.json").unlink()
    (home / ".claude.json").symlink_to(home / "nowhere.json")
    code, _, err = _pin(home, "--clear-stale")
    assert code == 1 and "link leads nowhere" in err
    (home / ".claude.json").unlink()
    if os.geteuid() != 0:
        (home / ".cursor").mkdir()
        (home / ".cursor").chmod(0)
        try:
            code, _, err = _pin(home, "--clear-stale")
        finally:
            (home / ".cursor").chmod(0o700)
        assert code == 1 and "unreadable config file: PermissionError" in err and "mcp.json" in err
    if (home / ".cursor").exists():
        (home / ".cursor").rmdir()
    (home / ".cursor").symlink_to(home / "unplugged" / "cursor")
    for action in (["--stale"], ["--clear-stale"]):
        code, _, err = _pin(home, *action)
        assert code == 1 and "link leads nowhere" in err and "pin --clear NAME" in err and "{}" in err
    (home / ".cursor").unlink()
    monkeypatch.setattr(Path, "cwd", lambda: (_ for _ in ()).throw(FileNotFoundError()))
    code, _, err = _pin(home, "--clear-stale")
    assert code == 1 and "cannot be resolved" in err
    assert _pinned(home) == {"kept", "gone"}


def test_an_extra_config_counts_its_rejected_entries_too(home: Path) -> None:
    _config(home, "{}")
    extra = home / "extra.json"
    extra.write_text(json.dumps({"mcpServers": {"kept": REJECTED}}))
    code, out, _ = _pin(home, "--clear-stale", "--json", "--config", str(extra))
    assert code == 0 and [s["name"] for s in json.loads(out)["stale_servers"]] == ["gone"]


def test_stale_pins_are_listed_with_what_removes_each(home: Path) -> None:
    pins = home / "pins.yaml"
    odd = "-o'dd na\nme & \"x"
    PinStore(path=pins).pin_server(odd, [ToolInfo(name="t")])
    before = pins.read_bytes()
    for action in ("--stale", "--clear-stale"):
        code, out, err = _pin(home, action)
        assert code == 0 and "`mcp-audit pin --clear NAME` and the same --pin-file as here." in out
        assert "pinned with --config FILE" in err and ".mcp.json" in err
        code, out, _ = _pin(home, action, "--json")
        assert code == 0
        entries = {entry["name"]: entry for entry in json.loads(out)["stale_servers"]}
        assert set(entries) == {"gone", odd}
    assert json.loads(out)["applied"] is False and json.loads(out)["removed_servers"] == []
    assert pins.read_bytes() == before
    assert CliRunner().invoke(cli.main, entries[odd]["clear_args"]).exit_code == 0
    assert _pinned(home) == {"kept", "gone"}


@pytest.mark.parametrize("pin_text", [None, "servers: [", "[]"])
def test_clear_stale_apply_is_refused_before_anything_is_read(
    home: Path, monkeypatch: pytest.MonkeyPatch, pin_text: str | None
) -> None:
    pins = home / "pins.yaml"
    if pin_text is not None:
        pins.write_text(pin_text)
    before = {path: path.read_bytes() for path in home.rglob("*") if path.is_file()}

    def read(*args: object, **kwargs: object) -> None:
        raise AssertionError("must not read anything")

    monkeypatch.setattr("mcp_audit.pinning.PinStore._load", read)
    monkeypatch.setattr("mcp_audit.pin_cli.discover_all_configs", read)
    for output in ([], ["--json"]):
        code, out, err = _pin(home, "--clear-stale", "--apply", *output)
        assert code == 1 and out == ""
        assert "cannot know for certain" in err and "mcp-audit pin --clear NAME" in err
    assert before == {path: path.read_bytes() for path in home.rglob("*") if path.is_file()}


def test_an_empty_name_is_a_name_and_the_arguments_work_from_another_folder(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scan(*args: object, **kwargs: object) -> None:
        raise AssertionError("must not scan or pin")

    (home / "keys").rename(home / "other-keys")
    key = os.path.join("other-keys", pin_signing.DEFAULT_SIGNING_KEY_PATH.name)
    PinStore(path=home / "pins.yaml", signing_key=home / key).pin_server("", [ToolInfo(name="t")])
    before = (home / "pins.yaml").read_bytes()
    # Behind a link, link/.. is the folder of the linked one, not this one.
    reviewed = home / "real" / "pins.yaml"
    (home / "real" / "sub").mkdir(parents=True)
    (home / "link").symlink_to(home / "real" / "sub")
    reviewed.write_bytes(before)
    args = ["--pin-file", "link/../pins.yaml", "--signing-key", key]
    result = CliRunner().invoke(cli.main, ["pin", "--clear-stale", "--json", *args])
    clear = {e["name"]: e["clear_args"] for e in json.loads(result.stdout)["stale_servers"]}[""]
    result = CliRunner().invoke(cli.main, ["pin", "--stale", *args])
    assert "the same --pin-file and --signing-key as here" in result.stdout
    monkeypatch.setattr("mcp_audit.pin_cli.run_scan", scan)
    monkeypatch.chdir(home / "real" / "sub")
    assert CliRunner().invoke(cli.main, clear).exit_code == 0
    assert set(PinStore(path=reviewed).pinned_servers()) == {"gone", "kept"}
    assert (home / "pins.yaml").read_bytes() == before
    for other in (["--status"], ["--server", "x"]):
        assert "mutually exclusive" in CliRunner().invoke(cli.main, ["pin", "--clear", "", *other]).output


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


def test_clear_removes_one_name_from_the_file_as_it_is_now(home: Path) -> None:
    store = PinStore(path=home / "pins.yaml")
    PinStore(path=home / "pins.yaml").pin_server("kept", [ToolInfo(name="newer")])
    newer = PinStore(path=home / "pins.yaml").entry_state("kept")
    assert store.remove_server("gone") is True
    assert _pinned(home) == {"kept"} and PinStore(path=home / "pins.yaml").entry_state("kept") == newer
    before = (home / "pins.yaml").read_bytes()
    code, out, _ = _pin(home, "--clear", "gome")
    assert code == 0 and "No pins for server 'gome'" in out and (home / "pins.yaml").read_bytes() == before


@pytest.mark.parametrize("change", ["repinned", "cleared"])
@pytest.mark.parametrize("output", [[], ["--json"]])
def test_refresh_does_not_apply_a_review_of_another_pin(
    home: Path, monkeypatch: pytest.MonkeyPatch, change: str, output: list[str]
) -> None:
    from mcp_audit import pin_cli

    review = pin_cli._refresh_security_deltas
    changed: list[bytes] = []

    async def connect(self: ServerConnector, srv: ServerConfig, **_: object) -> ServerAudit:
        return ServerAudit(server=srv, connection_status="connected", tools=[ToolInfo(name="mine")])

    def review_while_another_process_writes(*args: Any, **kwargs: Any) -> Any:
        other = PinStore(path=home / "pins.yaml")
        if change == "cleared":
            other.remove_server("kept")
        else:
            other.pin_server("kept", [ToolInfo(name="theirs")])
        changed.append((home / "pins.yaml").read_bytes())
        return review(*args, **kwargs)

    monkeypatch.setattr(ServerConnector, "connect", connect)
    monkeypatch.setattr(pin_cli, "_refresh_security_deltas", review_while_another_process_writes)
    code, _, err = _pin(home, "--refresh", "kept", "--apply", *output)
    assert code == 1 and "changed while it was being reviewed" in " ".join(err.split())
    assert (home / "pins.yaml").read_bytes() == changed[0]
    monkeypatch.setattr(pin_cli, "_refresh_security_deltas", review)
    assert _pin(home, "--refresh", "kept", "--apply")[0] == 0
    assert set(PinStore(path=home / "pins.yaml")._data["servers"]["kept"]["tools"]) >= {"mine"}
