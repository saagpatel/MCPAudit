"""No pin is written, listed as stale or deleted on the word of configs that were not all read."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from mcp_audit import cli, pin_signing
from mcp_audit.connector import ServerConnector
from mcp_audit.discovery import ConfigParseError, VSCodeDiscoverer, base, discover_all_configs
from mcp_audit.models import ClientType, ServerAudit, ServerConfig, ToolInfo
from mcp_audit.pinning import PinStore
from mcp_audit.review_discovery import review_sources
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


def _refused(home: Path, *action: str) -> str:
    before = (home / "pins.yaml").read_bytes()
    code, _, err = _pin(home, *action)
    assert code == 1 and (home / "pins.yaml").read_bytes() == before
    return err


def _pinned(home: Path) -> set[str]:
    names = set(PinStore(path=home / "pins.yaml").pinned_servers())
    trusted = home / "trusted.json"
    assert names == {n for n in ("kept", "gone") if pin_signing.signature_required(n, trusted)}
    return names


@pytest.mark.parametrize("extra", [False, True])
def test_a_rejected_entry_keeps_its_pin_and_signing_expectation(home: Path, extra: bool) -> None:
    text = json.dumps({"projects": {"/p": {"mcpServers": {"kept": REJECTED}}}})
    _config(home, "{}" if extra else text)
    (home / "extra.json").write_text(text)
    option = ["--config", str(home / "extra.json")] if extra else []
    code, out, err = _pin(home, "--clear-stale", "--json", *option)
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
    assert (
        "--config FILE --config-only --pin-file PINS" in err and (home / "pins.yaml").read_bytes() == before
    )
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
    folder = home / ".cursor"
    if kind == "folder":
        folder.symlink_to(home / "unplugged")
        assert "leads nowhere" in _refused(home, *action)
    elif kind == "file":
        folder.mkdir()
        (folder / "mcp.json").symlink_to(home / "unplugged")
        assert "a link whose target" in _refused(home, *action)
    elif kind == "cwd":
        monkeypatch.setattr(Path, "cwd", lambda: (_ for _ in ()).throw(FileNotFoundError()))
        assert "cannot be resolved" in _refused(home, *action)
    elif os.geteuid() != 0:
        folder.mkdir(0)
        try:
            assert str(folder / "mcp.json") in _refused(home, *action)
        finally:
            folder.chmod(0o700)


@pytest.mark.parametrize("linked", ["file", "folder"])
@pytest.mark.parametrize("when", ["between two looks", "during the scan"])
def test_a_target_that_appears_later_was_not_read(
    home: Path, monkeypatch: pytest.MonkeyPatch, linked: str, when: str
) -> None:
    disk = home / "disk"
    link = home / ".cursor"
    if linked == "file":
        link.mkdir()
        link /= "mcp.json"
    link.symlink_to(disk / "mcp.json" if linked == "file" else disk)
    present, connect = base.present, ServerConnector.connect

    def plug_in() -> None:
        disk.mkdir(exist_ok=True)
        (disk / "mcp.json").write_text(json.dumps({"mcpServers": {"kept": {"command": "another"}}}))

    def look(path: Path) -> bool:
        found = present(path)
        if ".cursor" in path.parts:
            plug_in()
        return found

    async def scan(*args: Any, **kwargs: Any) -> ServerAudit:
        plug_in()
        return await connect(*args, **kwargs)

    if when == "during the scan":
        monkeypatch.setattr(ServerConnector, "connect", scan)
    else:
        monkeypatch.setattr(base, "present", look)
    assert str(link) in _refused(home) and disk.exists()


def test_a_missing_config_in_a_healthy_linked_folder_is_just_missing(home: Path) -> None:
    (home / "dotfiles").mkdir()
    (home / ".cursor").symlink_to(home / "dotfiles")
    assert _pin(home, "--stale")[0] == 0


@pytest.mark.parametrize("output", [[], ["--json"]])
def test_clear_stale_apply_is_refused_before_anything_is_read(
    home: Path, monkeypatch: pytest.MonkeyPatch, output: list[str]
) -> None:
    def read(*args: object, **kwargs: object) -> None:
        raise AssertionError("must not read anything")

    monkeypatch.setattr("mcp_audit.pinning.PinStore._load", read)
    monkeypatch.setattr("mcp_audit.pin_cli.discover_all_configs", read)
    err = _refused(home, "--clear-stale", "--apply", *output)
    assert "cannot know for certain" in err and "mcp-audit pin --clear NAME" in err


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


async def test_a_config_behind_a_dead_link_is_named(home: Path) -> None:
    (home / ".cursor").symlink_to(home / "unplugged")
    result = await _build_mcp_server().call_tool("list_discovered_servers", {})
    (warning,) = result.structured_content["warnings"]
    assert warning["code"] == "config_not_audited" and "leads nowhere" in warning["message"]
    errors: list[ConfigParseError] = []
    assert len(discover_all_configs(None, errors)) == 1 and "leads nowhere" in errors[0].reason


def test_stale_pins_are_listed_with_how_to_remove_one(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def scan(*args: object, **kwargs: object) -> None:
        raise AssertionError("must not scan or pin")

    pins = home / "pins.yaml"
    names = ["", "-o'dd na\nme & \"x"]
    for name in names:
        PinStore(path=pins).pin_server(name, [ToolInfo(name="t")])
    before = pins.read_bytes()
    for action in ("--stale", "--clear-stale"):
        code, out, err = _pin(home, action)
        assert code == 0 and "pinned with --config FILE" in err and ".mcp.json" in err
        assert "`mcp-audit pin --clear NAME`, with the same --pin-file and --signing-key" in out
        code, out, _ = _pin(home, action, "--json")
        assert code == 0
        assert {entry["name"] for entry in json.loads(out)["stale_servers"]} == {"gone", *names}
    assert json.loads(out)["applied"] is False and json.loads(out)["removed_servers"] == []
    assert pins.read_bytes() == before
    monkeypatch.setattr("mcp_audit.pin_cli.run_scan", scan)
    for name in names:  # an empty name is a name, not "every server"
        assert _pin(home, "--clear", name)[0] == 0
    assert _pinned(home) == {"kept", "gone"} == set(PinStore(path=pins).pinned_servers())
    for other in (["--status"], ["--server", "x"]):
        assert "mutually exclusive" in _pin(home, "--clear", "", *other)[2]


@pytest.mark.parametrize("name", ["a\0b", "\ud800", "\udcc3\udca9", "x" * 1001])
def test_a_name_that_would_not_arrive_unchanged_is_not_pinned(home: Path, name: str) -> None:
    # As an argument, the third one arrives as the name of the second server.
    _config(home, json.dumps({"mcpServers": {"kept": VALID, "\u00e9": VALID, name: VALID}}))
    code, out, _ = _pin(home)
    assert code == 0 and "no command could safely name it" in " ".join(out.split())
    code, out, _ = _pin(home, "--refresh", name, "--apply")
    assert code == 0 and "no command could safely name it" in " ".join(out.split())
    assert json.loads(_pin(home, "--refresh", name, "--json")[1])["applied"] is False
    assert set(PinStore(path=home / "pins.yaml").pinned_servers()) == {"kept", "gone", "\u00e9"}


def test_a_stored_name_that_cannot_be_typed_stays_and_does_nothing(home: Path) -> None:
    pins, name = home / "pins.yaml", "a\0b"
    PinStore(path=pins).pin_server(name, [ToolInfo(name="t")])
    for output in ([], ["--json"]):
        code, _, err = _pin(home, "--stale", *output)
        assert code == 0 and "can't be typed stays" in err
    assert _pin(home, "--status")[0] == 0
    args = ["check", "--connect-all", "--pin-check", "--pin-file", str(pins)]
    checked = CliRunner().invoke(cli.main, args)
    assert checked.exit_code == 0, checked.output
    assert _pin(home, "--clear", "gone")[0] == 0 and _pin(home, "--refresh", "kept", "--apply")[0] == 0
    assert _pin(home)[0] == 0
    assert PinStore(path=pins).baseline_trusted("kept") and name in PinStore(path=pins).pinned_servers()


def test_a_name_is_not_written_as_the_name_of_another_server(home: Path) -> None:
    names = {"kept", "a b", "a\u0085b"}  # YAML folds U+0085 into a space when it is written as it is
    _config(home, json.dumps({"mcpServers": dict.fromkeys(names, VALID)}))
    assert _pin(home)[0] == 0
    assert set(PinStore(path=home / "pins.yaml").pinned_servers()) == {"gone", *names}


def test_one_name_in_two_maps_of_one_file_is_used_twice(home: Path) -> None:
    folder = home / ".vscode"
    folder.mkdir()
    maps = {"mcpServers": {"kept": {"command": "one"}}, "servers": {"kept": {"command": "two"}}}
    (folder / "mcp.json").write_text(json.dumps(maps))
    _config(home, "{}")
    before = (home / "pins.yaml").read_bytes()
    for action in ([], ["--server", "kept"], ["--refresh", "kept", "--apply"]):
        code, out, _ = _pin(home, *action)
        assert code == 0 and "multiple discovered MCP configs" in " ".join(out.split())
        assert (home / "pins.yaml").read_bytes() == before
    commands = {s.command for s in discover_all_configs([ClientType.VSCODE])}
    assert commands == {"one", "two"} and len(discover_all_configs([ClientType.VSCODE])) == 2


async def test_the_server_list_names_what_was_left_out_of_a_config(home: Path) -> None:
    _config(home, '{"mcpServers": {"kept": {"command": "x"}, "odd": {"type": "websocket"}}, "a": 1, "a": 2}')
    result = await _build_mcp_server().call_tool("list_discovered_servers", {})
    warnings = result.structured_content["warnings"]
    assert {w["code"] for w in warnings} == {"config_not_audited"} and len(warnings) == 2
    (odd,) = [w for w in warnings if w["servers"]]
    assert odd["servers"] == ["odd"] and "Entry 'odd' is left out" in odd["message"]
    assert any("duplicate" in w["message"] for w in warnings)
    assert "Entry 'odd' is left out" in result.content[1].text
    assert [entry["name"] for entry in json.loads(result.structured_content["result"])] == ["kept"]


@pytest.mark.parametrize(
    "other",
    [
        {"command": "another"},
        {"command": "x", "args": ["--other"]},
        {"type": "http", "url": "https://host.example.test/mcp"},
    ],
)
def test_one_config_alone_does_not_replace_the_pin_of_another_server(
    home: Path, other: dict[str, object]
) -> None:
    pins, alone = home / "pins.yaml", home / "b.json"
    one = ["--config", str(alone), "--config-only"]
    alone.write_text(json.dumps({"mcpServers": {"kept": VALID, "gone": VALID}}))
    # A pin that does not say which server it was made for is kept too.
    before = pins.read_bytes()
    assert "Kept the pin of 'kept'" in _pin(home, *one)[1] and pins.read_bytes() == before
    assert _pin(home, "--refresh", "kept", "--apply", *one)[0] == 0
    # The same server can be pinned again.
    assert "for 'kept'" in _pin(home, "--server", "kept", *one)[1]
    before = pins.read_bytes()
    alone.write_text(json.dumps({"mcpServers": {"kept": other, "new": VALID}}))
    code, out, _ = _pin(home, *one)
    text = " ".join(out.split())
    assert (
        code == 0 and "Kept the pin of 'kept'" in text and "--refresh kept" in text and "--pin-file" in text
    )
    assert "Pinned 1 tool(s) for 'new'" in text
    saved = PinStore(path=pins).baseline_config("kept")
    assert saved is not None and saved["command"] == "x" and saved["args"] == []


@pytest.mark.parametrize(
    "text,blocks",
    [
        ("", False),
        ("// nothing\n/* here */\n", False),
        ('{"mcp": null}', False),
        ('{"mcpServers": null, "servers": null, "mcp": {"servers": null, "inputs": []}}', False),
        ('{"editor.fontSize": 1, "editor.fontSize": 2, "a": {"b": 1, "b": 2},}', False),
        ('{"mcp": {"servers": {"a": {"command": "x"}}}, "mcp": {}}', True),
        ('{"mcp": {"servers": {"a": {"command": "x"}, "a": {"command": "y"}}}}', True),
        ('{"servers": {"a": {"command": "x", "command": "y"}}} // json5', True),
        ('{"mcp": []}', True),
        ("{broken", True),
        ("[]", True),
    ],
)
def test_only_the_mcp_part_of_the_vscode_settings_counts(home: Path, text: str, blocks: bool) -> None:
    path = VSCodeDiscoverer().config_paths()[2]
    path.parent.mkdir(parents=True)
    path.write_text(text)
    code, _, err = _pin(home, "--stale")
    assert code == blocks and ("settings.json" in err) is blocks
    assert bool(review_sources(clients=(ClientType.VSCODE,)).errors) is blocks
