"""No pin is written, listed as stale or deleted on the word of configs that were not all read."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli, pin_signing
from mcp_audit.connector import ServerConnector
from mcp_audit.discovery import base
from mcp_audit.models import ServerAudit, ServerConfig, ToolInfo
from mcp_audit.pinning import PinStore
from mcp_audit.server import _build_mcp_server

VALID = {"command": "x"}
REJECTED = {"command": "x", "type": "websocket"}


REFUSED = [
    [],
    ["--server", "kept"],
    ["--refresh", "kept"],
    ["--refresh", "kept", "--apply", "--json"],
    ["--stale"],
    ["--clear-stale", "--json"],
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
    store = PinStore(path=tmp_path / "pins.yaml")
    for name in ("kept", "gone"):
        store.pin_server(name, [ToolInfo(name="t")])
    _config(tmp_path, json.dumps({"mcpServers": {"kept": VALID}}))
    return tmp_path


@pytest.fixture(autouse=True)
def _servers_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    async def connect(self: ServerConnector, srv: ServerConfig, **_: object) -> ServerAudit:
        return ServerAudit(server=srv, connection_status="connected", tools=[ToolInfo(name="other")])

    monkeypatch.setattr(ServerConnector, "connect", connect)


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
@pytest.mark.parametrize("action", REFUSED)
def test_an_unread_config_refuses(home: Path, text: str, action: list[str]) -> None:
    _config(home, text)
    before = (home / "pins.yaml").read_bytes()
    code, out, err = _pin(home, *action)
    assert code == 1 and not out.strip() and "No pins were changed" in err and ".claude.json" in err
    assert "--config FILE --config-only" in err and (home / "pins.yaml").read_bytes() == before
    # What the message offers works meanwhile.
    good = home / "good.json"
    good.write_text(json.dumps({"mcpServers": {"kept": VALID}}))
    assert _pin(home, *action, "--config", str(good), "--config-only")[0] == 0
    assert _pin(home, "--status")[0] == 0
    assert _pin(home, "--clear", "gone")[0] == 0 and "gone" not in _pinned(home)


@pytest.mark.parametrize("kind", ["file", "folder", "locked", "cwd"])
@pytest.mark.parametrize("action", REFUSED)
def test_a_config_that_cannot_be_looked_at_refuses(
    home: Path, monkeypatch: pytest.MonkeyPatch, kind: str, action: list[str]
) -> None:
    if kind == "locked" and os.geteuid() == 0:
        pytest.skip("root may open every folder")
    folder, target = home / ".cursor", home / "unplugged"
    if kind == "folder":
        folder.symlink_to(target)
    elif kind != "cwd":
        folder.mkdir()
    if kind == "file":
        (folder / "mcp.json").symlink_to(target)
    if kind == "locked":
        folder.chmod(0)
    if kind == "cwd":
        monkeypatch.setattr(Path, "cwd", lambda: (_ for _ in ()).throw(FileNotFoundError()))
    before = (home / "pins.yaml").read_bytes()
    try:
        code, _, err = _pin(home, *action)
    finally:
        if kind == "locked":
            folder.chmod(0o700)
    said = {"cwd": "cannot be resolved", "locked": "mcp.json", "file": "a link whose target"}.get(
        kind, "leads nowhere"
    )
    assert code == 1 and said in err and (home / "pins.yaml").read_bytes() == before


@pytest.mark.parametrize("linked", ["file", "folder"])
def test_a_target_that_appears_between_two_looks_was_not_read(
    home: Path, monkeypatch: pytest.MonkeyPatch, linked: str
) -> None:
    disk = home / "disk"
    if linked == "file":
        (home / ".cursor").mkdir()
        (home / ".cursor" / "mcp.json").symlink_to(disk / "mcp.json")
    else:
        (home / ".cursor").symlink_to(disk)
    present = base.present

    def plug_in_after_the_first_look(path: Path) -> bool:
        found = present(path)
        if ".cursor" in path.parts and not disk.exists():
            disk.mkdir()
            (disk / "mcp.json").write_text(json.dumps({"mcpServers": {"kept": {"command": "another"}}}))
        return found

    monkeypatch.setattr(base, "present", plug_in_after_the_first_look)
    before = (home / "pins.yaml").read_bytes()
    code, _, err = _pin(home)
    assert disk.exists() and code == 1 and str(home / ".cursor") in err
    assert (home / "pins.yaml").read_bytes() == before


def test_a_missing_config_in_a_healthy_linked_folder_is_just_missing(home: Path) -> None:
    (home / "dotfiles").mkdir()
    (home / ".cursor").symlink_to(home / "dotfiles")
    assert _pin(home, "--stale")[0] == 0


@pytest.mark.parametrize("action", REFUSED[:4])
def test_a_disk_plugged_in_during_the_scan_does_not_make_it_complete(
    home: Path, monkeypatch: pytest.MonkeyPatch, action: list[str]
) -> None:
    target = home / "disk" / "mcp.json"
    (home / ".cursor").symlink_to(home / "disk")

    async def connect(self: ServerConnector, srv: ServerConfig, **_: object) -> ServerAudit:
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps({"mcpServers": {"kept": {"command": "another"}}}))
        return ServerAudit(server=srv, connection_status="connected", tools=[ToolInfo(name="other")])

    monkeypatch.setattr(ServerConnector, "connect", connect)
    before = (home / "pins.yaml").read_bytes()
    code, _, err = _pin(home, *action)
    assert target.exists() and code == 1 and "leads nowhere" in err
    assert (home / "pins.yaml").read_bytes() == before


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
    twin = {"mcpServers": {"kept": VALID}, "projects": {"/p": {"mcpServers": {"kept": REJECTED}}}}
    _config(home, json.dumps(twin))
    before = (home / "pins.yaml").read_bytes()
    for action in (["--refresh", "kept", "--apply"], ["--server", "kept"], []):
        assert "multiple discovered MCP configs" in " ".join(_pin(home, *action)[1].split())
        assert (home / "pins.yaml").read_bytes() == before


@pytest.mark.parametrize("option", ["--pin-file", "--signing-key", "--config"])
def test_an_empty_path_is_not_the_default(home: Path, option: str) -> None:
    result = CliRunner().invoke(cli.main, ["pin", "--clear", "gone", option, ""])
    assert result.exit_code == 2 and f"{option} needs a path" in result.stderr


@pytest.mark.parametrize("action", [[], ["--refresh", "kept"], ["--stale"]])
@pytest.mark.parametrize(
    "argument,reason",
    [
        ("https://user:made-up-password@host.example.test/x.json", "file not found"),
        ("a\n\x1b[31mb token=made-up-password", "file not found"),
        ("folder", "not a JSON file"),
        ("broken.json", "not a JSON file"),
    ],
)
def test_the_message_about_a_config_repeats_no_password(
    home: Path, action: list[str], argument: str, reason: str
) -> None:
    (home / "folder").mkdir()
    (home / "broken.json").write_text('{"token": "made-up-password"')
    code, _, err = _pin(home, *action, "--config", argument)
    assert code == 1 and reason in err and err.count("\n") == 1
    assert "made-up-password" not in err and "\x1b" not in err


@pytest.mark.parametrize("name", ["a\0b", "\ud800"])
def test_a_name_that_no_command_can_hold(home: Path, name: str) -> None:
    _config(home, json.dumps({"mcpServers": {"kept": VALID, name: VALID}}))
    code, out, _ = _pin(home)
    assert code == 0 and "no command could name it" in " ".join(out.split())
    assert _pinned(home) == {"kept", "gone"}
    if name == "a\0b":  # YAML cannot hold the other one
        pins = home / "pins.yaml"
        PinStore(path=pins).pin_server(name, [ToolInfo(name="t")])
        _config(home, json.dumps({"mcpServers": {"kept": VALID}}))
        entries = {e["name"]: e for e in json.loads(_pin(home, "--stale", "--json")[1])["stale_servers"]}
        assert entries[name]["clear_args"] is None and entries["gone"]["clear_args"]
        assert "can't be typed stays" in _pin(home, "--stale")[1]
        # It is true that the entry does nothing.
        assert _pin(home, "--status")[0] == 0
        checked = CliRunner().invoke(
            cli.main, ["check", "--connect-all", "--pin-check", "--pin-file", str(pins)]
        )
        assert checked.exit_code == 0, checked.output
        assert _pin(home, "--clear", "gone")[0] == 0 and _pin(home, "--refresh", "kept", "--apply")[0] == 0
        assert _pin(home)[0] == 0
        assert PinStore(path=pins).baseline_trusted("kept") and name in PinStore(path=pins).pinned_servers()


def test_discover_names_a_config_behind_a_dead_link(home: Path) -> None:
    (home / ".cursor").symlink_to(home / "unplugged")
    result = CliRunner().invoke(cli.main, ["discover"])
    assert result.exit_code == 0 and "leads nowhere" in " ".join(result.output.split())


async def test_the_server_list_names_a_config_behind_a_dead_link(home: Path) -> None:
    (home / ".cursor").symlink_to(home / "unplugged")
    result = await _build_mcp_server().call_tool("list_discovered_servers", {})
    (warning,) = result.structured_content["warnings"]
    assert warning["code"] == "config_not_audited" and "leads nowhere" in warning["message"]
    assert [entry["name"] for entry in json.loads(result.structured_content["result"])] == ["kept"]


def test_absolute_paths_need_no_current_folder(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = home / "one.json"
    config.write_text(json.dumps({"mcpServers": {"kept": VALID}}))

    def gone() -> str:
        raise FileNotFoundError

    monkeypatch.setattr(os, "getcwd", gone)
    code, out, _ = _pin(home, "--stale", "--json", "--config", str(config), "--config-only")
    assert code == 0 and json.loads(out)["stale_servers"][0]["clear_args"][-1] == str(home / "pins.yaml")
