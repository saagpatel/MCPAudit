"""A pin is made, kept and removed under exactly the server's name."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from mcp_audit import cli, pin_signing
from mcp_audit.connector import ServerConnector
from mcp_audit.models import ServerAudit, ServerConfig, ToolInfo
from mcp_audit.pinning import PinStore


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A made-up home with a signing key and a signed pin for `kept`."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    trusted = tmp_path / "trusted.json"
    key = pin_signing.generate_keypair(tmp_path / "keys", trusted)
    monkeypatch.setattr(pin_signing, "DEFAULT_SIGNING_KEY_PATH", key.private_key_path)
    monkeypatch.setattr(pin_signing, "DEFAULT_TRUSTED_KEYS_PATH", trusted)
    _store(tmp_path).pin_server("kept", [ToolInfo(name="t")])

    async def connect(self: ServerConnector, srv: ServerConfig, **_: object) -> ServerAudit:
        tools = [ToolInfo(name="other")] * (2 if srv.command == "says-it-twice" else 1)
        return ServerAudit(server=srv, connection_status="connected", tools=tools)

    monkeypatch.setattr(ServerConnector, "connect", connect)
    return tmp_path


def _store(home: Path) -> PinStore:
    return PinStore(path=home / "pins.yaml")


def _config(home: Path, *names: str, command: str = "x") -> None:
    servers = {name: {"command": command if name == "kept" else "x"} for name in names}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}))


def _pin(home: Path, *args: str) -> tuple[int, str]:
    result = CliRunner().invoke(cli.main, ["pin", *args, "--pin-file", str(home / "pins.yaml")])
    return result.exit_code, " ".join(result.output.split())


def _alone(home: Path, *args: str) -> tuple[int, str]:
    return _pin(home, "--config", str(home / ".claude.json"), "--config-only", *args)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "a\0b",
        "a\ud800",
        "a\udcff",
        "a\u0085b",
        "a\u2028b",
        "a\u00a0b",
        "a\nb",
        "a" * 1001,
        "\U0001f600" * 251,
    ],
    ids=ascii,
)
def test_a_name_that_cannot_be_kept_exactly_is_skipped(home: Path, name: str) -> None:
    _config(home, name, "valid")
    code, out = _pin(home)
    assert code == 0 and "a pinned name has 1 to 1000 bytes" in out
    assert _store(home).pinned_servers() == ["kept", "valid"]
    if name:
        before = (home / "pins.yaml").read_bytes()
        assert "a pinned name has 1 to 1000 bytes" in _pin(home, "--refresh", name, "--apply")[1]
        assert (home / "pins.yaml").read_bytes() == before


@pytest.mark.parametrize(
    "name",
    [
        "a" * 1000,
        "\U0001f600" * 110,
        "\u20ac" * 333,
        "word  " * 160,
        " a ",
        "--status",
        "null",
        "1",
        "<<",
        "~",
    ]
    + ["a: b # c", 'it\'s "x" \\x85', "[bold]x[/bold]"],
    ids=ascii,
)
def test_a_name_that_is_taken_comes_back_unchanged(home: Path, name: str) -> None:
    _config(home, name)
    assert _pin(home)[0] == 0
    store = _store(home)
    assert set(store.pinned_servers()) == {"kept", name} and store.baseline_trusted(name)
    assert _pin(home, "--refresh", name, "--apply")[0] == 0
    assert _pin(home, "--clear", name)[0] == 0
    assert _store(home).pinned_servers() == ["kept"]


@pytest.mark.parametrize("option", ["--server", "--refresh", "--clear"])
def test_an_empty_name_is_not_every_server(home: Path, option: str) -> None:
    _config(home, "kept", "new")
    before = (home / "pins.yaml").read_bytes()
    code, out = _pin(home, option, "")
    assert code == 2 and "cannot be empty" in out and (home / "pins.yaml").read_bytes() == before


@pytest.mark.parametrize("name", ["a\u0080b", "a\0b", "ab ", "", "a\u3164b"], ids=ascii)
def test_an_old_name_is_shown_exactly_and_can_be_removed_as_shown(home: Path, name: str) -> None:
    store = _store(home)
    store.pin_server("ab", [ToolInfo(name="t")])
    store.pin_server(name, [ToolInfo(name="t")])
    _config(home, "kept", "ab")
    assert ascii(name) in _pin(home, "--stale")[1]
    (entry,) = json.loads(_pin(home, "--stale", "--json")[1])["stale_servers"]
    assert entry["name"] == name
    command = [sys.executable, "-c", "import sys; print(ascii(sys.argv[1]))", ascii(name)]
    passed = subprocess.run(command, capture_output=True, text=True, check=True).stdout
    assert passed.strip() == ascii(ascii(name)), "a real command line carries the shown form"
    assert _pin(home, "--clear", ascii(name))[0] == 0
    assert sorted(_store(home).pinned_servers()) == ["ab", "kept"]


def test_the_list_clear_and_apply_agree_on_the_exact_name(home: Path) -> None:
    pins, old = home / "pins.yaml", "a\u0085b"
    # "Z" goes first, so the file is written once more while the old name is still in it.
    for name in ("ab", old, "Z"):
        _store(home).pin_server(name, [ToolInfo(name="t")])
    _config(home, "kept", "ab")
    before = pins.read_bytes()
    for action in ("--stale", "--clear-stale"):
        assert "'a\\x85b'" in _pin(home, action)[1]
        listed = json.loads(_pin(home, action, "--json")[1])["stale_servers"]
        assert [entry["name"] for entry in listed] == ["Z", old]
    assert _pin(home, "--clear", "'a\\x85b'")[0] == 0
    assert sorted(_store(home).pinned_servers()) == ["Z", "ab", "kept"]
    pins.write_bytes(before)
    code, out = _pin(home, "--clear-stale", "--apply", "--json")
    assert code == 0 and json.loads(out)["removed_servers"] == ["Z", old]
    assert sorted(_store(home).pinned_servers()) == ["ab", "kept"]


def test_the_exact_name_goes_before_the_shown_form(home: Path) -> None:
    _store(home).pin_server("'kept'", [ToolInfo(name="t")])
    assert _pin(home, "--clear", "'kept'")[0] == 0
    assert _store(home).pinned_servers() == ["kept"]


@pytest.mark.parametrize("command", ["x", "says-it-twice"])
@pytest.mark.parametrize("trusted", [True, False])
def test_one_config_alone_keeps_every_pin_and_adds_the_new_ones(
    home: Path, command: str, trusted: bool
) -> None:
    pins = home / "pins.yaml"
    if not trusted:
        data = yaml.safe_load(pins.read_text())
        data["servers"]["kept"]["tools"]["t"]["hash"] = "0" * 64
        pins.write_text(yaml.safe_dump(data))
    assert _store(home).baseline_trusted("kept") is trusted
    before = yaml.safe_load(pins.read_text())["servers"]
    _config(home, "kept", "new", command=command)
    code, out = _alone(home)
    assert code == 0 and "Kept the existing pin of 'kept'. To review it, use --refresh NAME" in out
    assert "--pin-file" not in out
    after = yaml.safe_load(pins.read_text())["servers"]
    assert after.pop("new") and after == before
    assert _alone(home, "--server", "kept")[0] == 0
    assert yaml.safe_load(pins.read_text())["servers"]["kept"] == before["kept"]


def test_whether_a_pin_exists_is_decided_under_the_lock(home: Path) -> None:
    first, second = _store(home), _store(home)
    assert first.pin_server("new", [ToolInfo(name="a")], replace=False)
    before = (home / "pins.yaml").read_bytes()
    assert not second.pin_server("new", [ToolInfo(name="b")], replace=False)
    assert (home / "pins.yaml").read_bytes() == before
    assert second.pin_server("new", [ToolInfo(name="b")])
