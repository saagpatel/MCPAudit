"""No pin is written, listed as stale or deleted on the word of configs that were not all read."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import asdict
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from mcp_audit import cli, pin_signing, pinning
from mcp_audit.connector import ServerConnector
from mcp_audit.discovery import ConfigParseError
from mcp_audit.discovery.vscode import VSCodeDiscoverer
from mcp_audit.models import ClientType, ServerAudit, ServerConfig, ToolInfo
from mcp_audit.pinning import PinStore
from mcp_audit.review_discovery import review_sources

VALID = {"command": "x"}
REJECTED = {"command": "x", "type": "websocket"}
ACTIONS = "|--server kept|--refresh kept|--refresh kept --apply --json|--stale|--clear-stale --json"
REFUSED = [action.split() for action in (ACTIONS + "|--clear-stale --apply").split("|")]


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
        with (tmp_path / "connected").open("a") as calls:
            calls.write(f"{srv.name}\n")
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
    assert code == 1 and not out and "No pins were changed" in err and "delete" not in err
    assert (home / "pins.yaml").read_bytes() == before
    assert not (home / "connected").exists(), "it connected to a server before it refused"
    return err


UNREAD = """{broken||[]|{"mcpServers": []}|{"mcpServers": {"kept": {"command": "x"}}, "mcpServers": {}}
|{"projects": {"/p": 5, "/q": {"mcpServers": {"kept": {"command": "x"}}}}}"""


@pytest.mark.parametrize("text", UNREAD.split("|"))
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
def test_dead_links_and_extra_configs_refuse_too(home: Path, action: list[str]) -> None:
    place = home / "me:made-up-password@host"
    place.mkdir()
    os.chdir(place)
    (place / ".vscode").symlink_to(home / "unplugged")
    (place / ".mcp.json").write_text("{broken")
    err = _refused(home, *action)
    assert "leads nowhere" in err and ".mcp.json: invalid" in err and "made-up-password" not in err
    harmless = home / "GoogleDrive-me@example.com"
    harmless.mkdir()
    os.chdir(harmless)
    (harmless / ".vscode").symlink_to(home / "unplugged")
    assert f"{harmless}/.vscode/mcp.json: a link" in _refused(home, *action)
    extra = home / "extra.json"
    assert "not found" in _refused(home, *action, "--config", str(extra))
    (place / "no-map.json").write_text("{}")
    err = _refused(home, *action, "--config", str(place / "no-map.json"))
    assert "no server map" in err and "made-up-password" not in err
    extra.write_text('{"token": "made-up-password"')
    _config(home, "{broken")
    err = _refused(home, *action, "--config", str(extra))
    assert "made-up-password" not in err and f"{extra}: invalid" in err and ".claude.json: invalid" in err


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
def test_only_a_key_repeated_near_servers_refuses(home: Path, file: str, inside: bool) -> None:
    path = _vscode_settings() if file == "settings.json" else home / file
    path.parent.mkdir(exist_ok=True)
    path.write_text((INSIDE if inside else OUTSIDE)[file])
    for action in REFUSED:
        if inside:
            assert path.name in _refused(home, *action)
        else:
            assert _pin(home, *action)[0] == 0


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        (["--clear-stale", "--apply", "--config", ""], 2),
        *[([*action, "--clear", ""], 2) for action in ([], ["--status"], ["--stale"], ["--clear-stale"])],
        *[([option, ""], 2) for option in ("--server", "--refresh")],
    ],
)
def test_an_empty_option_is_not_no_option(home: Path, action: list[str], expected: int) -> None:
    _add(home, "")
    before = (home / "pins.yaml").read_bytes()
    assert _pin(home, *action)[0] == expected and (home / "pins.yaml").read_bytes() == before
    assert not (home / "connected").exists()


@pytest.mark.parametrize(
    ("other", "same"),
    [
        ({"type": "stdio", "args": [], "headers": {}, "x": "", "y": None}, True),
        *[(other, False) for other in ({"env": {"K": "2"}}, {"command": "y"}, {"x": False}, {"x": 0})],
    ],
)
def test_two_maps_of_one_file(home: Path, other: dict[str, object], same: bool) -> None:
    (home / ".vscode").mkdir()
    entry = {"command": "x", "env": {"K": "1"}}
    maps = {"servers": {"twice": entry}, "mcp": {"servers": {"twice": entry | other}}}
    (home / ".vscode" / "mcp.json").write_text(json.dumps(maps))
    for action in ([], ["--server", "twice"], ["--refresh", "twice", "--apply"]):
        code, out, _ = _pin(home, *action)
        assert code == 0 and ("multiple discovered MCP configs" in out) is not same
    assert ("twice" in PinStore(path=home / "pins.yaml").pinned_servers()) is same
    assert ("twice" in (home / "connected").read_text()) is same
    found = review_sources(include_discovered=True, scan_compatible=True).servers
    assert [server.name for server in found].count("twice") == (1 if same else 2)
    assert [ServerConfig(**server.model_dump()) for server in found] == found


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
    assert after.pop("new") and after == before and "kept" not in (home / "connected").read_text()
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


def test_clear_stale_judges_by_one_reading(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A config that is unreadable for that one reading is enough, whatever it is before and after."""
    readings: list[int] = []

    def read(_: object, errors: list[ConfigParseError]) -> list[ServerConfig]:
        readings.append(1)
        errors.append(ConfigParseError("x.json", ClientType.CURSOR, "unreadable config file: OSError"))
        return []

    monkeypatch.setattr("mcp_audit.pin_cli.discover_all_configs", read)
    _refused(home, "--clear-stale", "--apply")
    assert len(readings) == 1


def _vscode_settings() -> Path:
    settings = VSCodeDiscoverer().config_paths()[-1]
    settings.parent.mkdir(parents=True)
    return settings


@pytest.mark.parametrize(
    ("text", "removed"),
    [('{"mcpServers": null}', True), ("// none", True), ("", False), ("\ufeff", False), ("\r\n", False)],
)
def test_only_a_discovered_file_can_say_no_servers(home: Path, text: str, removed: bool) -> None:
    """--clear-stale --apply never removes a pin that 4.0.0 kept: it refused all of these with --config."""
    named, action = home / "named.json", ["--clear-stale", "--apply", "--json"]
    named.write_text(text)
    assert "named.json" in _refused(home, *action, "--config", str(named))
    checked = CliRunner().invoke(cli.main, ["check", "--config", str(named), "--config-only"])
    assert checked.exit_code == 1 and "Scanned: no" in checked.output
    (home / ".cursor").mkdir()
    (home / ".cursor" / "mcp.json").write_text(text)
    if removed:
        assert json.loads(_pin(home, *action)[1])["removed_servers"] == ["gone"]
    else:
        err, said = _refused(home, *action), '{"mcpServers": {}}'
        assert "empty config file" in err and said in err
        (home / ".cursor" / "mcp.json").write_text(said)
        assert _pin(home, *action)[0] == 0


@pytest.mark.parametrize("start", ["// a\n", "// a\r", "// a\u2028", "// a\u2029", "// still a comment ", ""])
def test_a_server_after_a_comment_keeps_its_pin(home: Path, start: str) -> None:
    text = start and start + '{"mcp": {"servers": {"gone": {"command": "x"}}}}'
    _vscode_settings().write_bytes(text.encode())
    removed = json.loads(_pin(home, "--clear-stale", "--apply", "--json")[1])["removed_servers"]
    assert removed == (["gone"] if not start or "still" in start else [])


def _names(home: Path) -> list[str]:
    return sorted(PinStore(path=home / "pins.yaml").pinned_servers())


def _add(home: Path, *names: str) -> None:
    for name in names:
        PinStore(path=home / "pins.yaml").pin_server(name, [ToolInfo(name="t")])


@pytest.mark.parametrize("action", ["--stale", "--clear-stale"])
def test_every_name_is_shown_complete_and_its_command_clears_it_alone(
    home: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, action: str
) -> None:
    monkeypatch.setenv("COLUMNS", "40")
    names = ["deploy  helper", "github-enterprise-prod", "github-enterprise-test", "a\x80b", "[b]x[/b]"]
    names += ["\u5929\u6c17" * 40, "a\u200bb", "line\nbreak", "", "team$REGION", "it's", "--status", "=sh"]
    others = ["a\\x80b", "ab", "deploy helper", "gone", "kept", "teamwest"]
    _add(home, *others, *names)
    _config(home, json.dumps({"mcpServers": dict.fromkeys(others, VALID)}))
    result = CliRunner().invoke(cli.main, ["pin", action, "--pin-file", str(home / "pins.yaml")])
    lines = result.stdout.splitlines()
    assert [line for line in lines if line[:1] in ("'", '"')] == [ascii(name) for name in sorted(names)]
    (home / "mcp-audit").write_text("#!/bin/sh\nprintf '%s\\0' \"$@\"\n")
    (home / "mcp-audit").chmod(0o700)
    environment = {"PATH": f"{home}:/usr/bin:/bin", "REGION": "west"}
    hard = ["", "a\x80b", "a\u200bb", "line\nbreak"]
    typed = [name for name in sorted(names) if name not in hard]
    assert sum("removes ALL listed pins" in line for line in lines) == len(hard)
    for name, line in zip(typed, [line for line in lines if "mcp-audit pin" in line], strict=True):
        for shell in (["/bin/zsh", "-f"], ["/bin/sh"])[not Path("/bin/zsh").exists() :]:
            run = subprocess.run([*shell, "-c", line], env=environment, capture_output=True, check=True)
            given = run.stdout.decode().split("\0")[:-1]
            assert given == ["pin", "--clear", name, "--pin-file", str(home / "pins.yaml")]
        assert CliRunner().invoke(cli.main, given).exit_code == 0
        assert name not in _names(home)
    assert _names(home) == sorted(others + hard)
    assert _pin(home, "--clear", "line\nbreak")[0] == 0 and "line\nbreak" not in _names(home)
    for hidden in ("me:made-up-password@host", "line\nbreak"):
        (home / hidden).mkdir()
        (home / hidden / "pins.yaml").write_text("servers: {old: {tools: {}}}")
        out = CliRunner().invoke(cli.main, ["pin", action, "--pin-file", f"{home / hidden}/pins.yaml"]).stdout
        assert "'old'" in out and "mcp-audit pin" not in out and "with the same --pin-file" in out
        for option in ("--stale", "--status", "--clear-stale"):
            args = ["pin", option, "--json", "--pin-file", f"{home / hidden}/pins.yaml"]
            out += CliRunner().invoke(cli.main, args).stdout
        (home / hidden / "pins.yaml").write_text('servers: ["made-up-password", @]')
        for args in (["--status"], ["--clear", "old"]):
            result = CliRunner().invoke(cli.main, ["pin", *args, "--pin-file", f"{home / hidden}/pins.yaml"])
            out += result.output
        assert "cannot parse pin file" in " ".join(out.split()) and "Failed to parse" in caplog.text
        assert "made-up-password" not in "".join((out + caplog.text).split())


@pytest.mark.parametrize("command", [["pin"], ["baseline", "pin"]])
@pytest.mark.parametrize("place", ["", "."])
def test_an_unknown_home_is_not_one_without_servers(
    home: Path, monkeypatch: pytest.MonkeyPatch, command: list[str], place: str
) -> None:
    (home / "elsewhere").mkdir()
    monkeypatch.chdir(home / "elsewhere")
    monkeypatch.setenv("HOME", place)
    file, before = ["--pin-file", str(home / "pins.yaml")], (home / "pins.yaml").read_bytes()
    for action in (["--stale"], ["--clear-stale", "--apply"]):
        result = CliRunner().invoke(cli.main, [*command, *action, *file])
        assert result.exit_code == 1 and "Set HOME" in result.stderr
    assert (home / "pins.yaml").read_bytes() == before
    alone = ["--stale", "--config", str(home / ".claude.json"), "--config-only"]
    for action in (alone, ["--clear", "gone"]):
        assert CliRunner().invoke(cli.main, [*command, *action, *file]).exit_code == 0


def test_a_text_that_matches_no_pin_removes_nothing(home: Path) -> None:
    data = yaml.safe_load((home / "pins.yaml").read_text())
    data["servers"]["nothing"] = None
    (home / "pins.yaml").write_text(yaml.safe_dump(data))
    assert _pin(home, "--clear", "nothing")[0] == 0
    before = (home / "pins.yaml").read_bytes()
    for text in ("github-enterpr...", "Kept", "nothing", "'kept'"):
        code, out, err = _pin(home, "--clear", text)
        assert code == 1 and not out and "No pin matches" in err
    assert (home / "pins.yaml").read_bytes() == before


def test_a_pin_made_anew_after_the_list_stays(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Without tools neither the count nor the times of tools tell the new pin from the old one.
    server = ServerConfig(
        name="again", client=ClientType.CURSOR, config_path="x", command="old", args=["raw-argument"]
    )
    PinStore(path=home / "pins.yaml").pin_server("again", [], server, redact_args=False)
    _add(home, "lost")
    tool = ToolInfo(name="t", input_schema={"const": True})
    PinStore(path=home / "pins.yaml").pin_server("typed", [tool])
    listed = PinStore.stale_baselines

    def then_pin(store: PinStore, names: set[str]) -> list[pinning.StalePinStatus]:
        stale = listed(store, names)
        assert len(set(stale)) == 4 and "raw-argument" not in str([asdict(status) for status in stale])
        assert not PinStore(path=store.path).remove_stale(stale[0]), "it has listed nothing itself"
        new = server.model_copy(update={"command": "new"})
        PinStore(path=home / "pins.yaml").pin_server("again", [], new)
        PinStore(path=home / "pins.yaml").remove_server("lost")
        text = (home / "pins.yaml").read_text()
        (home / "pins.yaml").write_text(text.replace("const: true", "const: 1"))
        return stale

    monkeypatch.setattr(PinStore, "stale_baselines", then_pin)
    code, out, err = _pin(home, "--clear-stale", "--apply", "--json")
    assert code == 0 and json.loads(out)["removed_servers"] == ["gone"] and "Left out 'again'" in err
    assert _names(home) == ["again", "kept", "typed"] and json.loads(out)["pinned_server_count"] == 5


def test_a_removal_that_stops_halfway_leaves_one_name_to_clear(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _add(home, "more", "")
    _config(home, json.dumps({"mcpServers": dict.fromkeys(("kept", "more"), VALID)}))

    def fail(*_: object) -> None:
        raise pin_signing.PinSigningError("disk full")

    with monkeypatch.context() as broken:
        broken.setattr(pin_signing, "_write_json", fail)
        for name, advice in (("", "No command"), ("gone", "once more with the same --pin-file and")):
            code, _, err = _pin(home, "--clear-stale", "--apply")
            assert code == 1 and f"{name!a} is removed" in err and advice in " ".join(err.split())
    assert _names(home) == ["kept", "more"]
    assert pin_signing.expected_servers(home / "trusted.json") == {"", "gone", "kept", "more"}
    assert _pin(home, "--clear", "gone")[0] == 0 and _pin(home, "--clear", "gone")[0] == 1
