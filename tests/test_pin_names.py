"""A pin is made, kept and removed under exactly the server's name."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from contextlib import AbstractContextManager
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from mcp_audit import cli, pin_signing, pinning
from mcp_audit.connector import ServerConnector
from mcp_audit.discovery import discover_all_configs
from mcp_audit.models import ClientType, ServerAudit, ServerConfig, ToolInfo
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


REFUSED = ["", "a\0b", "a\ud800", "a\udcff", "a\u0085b", "a\u2028b", "a\nb"]
REFUSED += ["a" * 1001, "\U0001f600" * 251, "\U0010ffff" * 110]
TAKEN = [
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
TAKEN += ["a: b # c", 'it\'s "x" \\x85', "[bold]x[/bold]", "a\u00a0b", "a\u3000b", "a\u200cb"]
TAKEN += ["\U0001f468\u200d\U0001f4bb", "\ufeffa", "a\u202eb", "\U0010ffff" * 250]


@pytest.mark.parametrize("name", REFUSED, ids=ascii)
def test_a_name_that_cannot_be_kept_exactly_is_skipped(home: Path, name: str) -> None:
    _config(home, name, "valid")
    code, out = _pin(home)
    assert code == 0 and "a pinned name has 1 to 1000 bytes" in out
    assert _store(home).pinned_servers() == ["kept", "valid"]
    if name:
        before = (home / "pins.yaml").read_bytes()
        assert "a pinned name has 1 to 1000 bytes" in _pin(home, "--refresh", name, "--apply")[1]
        assert (home / "pins.yaml").read_bytes() == before


@pytest.mark.parametrize("name", TAKEN, ids=ascii)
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


def test_a_text_that_matches_two_pins_or_none_removes_nothing(home: Path) -> None:
    _store(home).pin_server("'kept'", [ToolInfo(name="t")])
    before = (home / "pins.yaml").read_bytes()
    code, out = _pin(home, "--clear", "'kept'")
    assert code == 1 and "Two pins match: \"'kept'\" and 'kept'" in out
    code, out = _pin(home, "--clear", "'github-enterpr...")
    assert code == 1 and "No pin matches" in out and "Removed" not in out
    assert (home / "pins.yaml").read_bytes() == before
    assert _pin(home, "--clear", ascii("'kept'"))[0] == 0
    assert _store(home).pinned_servers() == ["kept"]
    assert _pin(home, "--clear", "kept")[0] == 0 and not _store(home).pinned_servers()


@pytest.mark.parametrize("action", ["--stale", "--clear-stale"])
def test_every_name_is_shown_complete_on_its_own_line(
    home: Path, monkeypatch: pytest.MonkeyPatch, action: str
) -> None:
    monkeypatch.setenv("COLUMNS", "40")
    names = [
        "deploy helper  production",
        "github-enterprise-prod",
        "github-enterprise-test",
        "\u5929\u6c17" * 40,
    ]
    for name in ("deploy helper production", *names):
        _store(home).pin_server(name, [ToolInfo(name="t")])
    _config(home, "kept", "deploy helper production")
    args = ["pin", action, "--pin-file", str(home / "pins.yaml")]
    lines = CliRunner().invoke(cli.main, args).stdout.splitlines()
    assert [line for line in lines if line.startswith("'")] == [ascii(name) for name in names]
    for name in names:
        assert _pin(home, "--clear", ascii(name))[0] == 0
    assert set(_store(home).pinned_servers()) == {"kept", "deploy helper production"}


def test_a_pin_made_anew_after_the_list_stays(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Without tools neither the count nor the times of tools tell the new pin from the old one.
    server = ServerConfig(name="again", client=ClientType.CURSOR, config_path="x", command="old")
    for name in ("again", "gone"):
        _store(home).pin_server(name, [], server)
    _config(home, "kept")

    def read(*args: object, **kwargs: object) -> list[ServerConfig]:
        _store(home).pin_server("again", [], server.model_copy(update={"command": "new"}))
        return discover_all_configs(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("mcp_audit.pin_cli.discover_all_configs", read)
    result = CliRunner().invoke(
        cli.main, ["pin", "--clear-stale", "--apply", "--json", "--pin-file", str(home / "pins.yaml")]
    )
    assert result.exit_code == 0 and json.loads(result.stdout)["removed_servers"] == ["gone"]
    assert "Left out 'again'" in result.stderr
    assert sorted(_store(home).pinned_servers()) == ["again", "kept"]


def test_the_same_clear_finishes_a_half_done_removal(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("a\0b", "gone", "forgotten"):
        _store(home).pin_server(name, [ToolInfo(name="t")])
    pin_signing.forget_servers({"forgotten"}, home / "trusted.json")
    _config(home, "kept")
    write, writes = pin_signing._write_json, []

    def fail(*args: object) -> None:
        writes.append(args)
        raise OSError("disk full")

    monkeypatch.setattr(pin_signing, "_write_json", fail)
    code, out = _pin(home, "--clear-stale", "--apply")
    # Only what is left is named, and no path: a shown one can be another file's.
    assert code == 1 and len(writes) == 1 and out.endswith("for: 'a\\x00b', 'gone'") and str(home) not in out
    assert _store(home).pinned_servers() == ["kept"]
    monkeypatch.setattr(pin_signing, "_write_json", write)
    assert _pin(home, "--clear", "'a\\x00b'")[0] == _pin(home, "--clear", "gone")[0] == 0
    assert _store(home).removable_names() == {"kept"} and _pin(home, "--clear", "gone")[0] == 1


def test_a_clear_finds_its_one_match_under_the_lock(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lock = pinning._file_lock

    def late(path: Path) -> AbstractContextManager[None]:
        monkeypatch.setattr(pinning, "_file_lock", lock)
        for name in ("a", "'a'"):
            _store(home).pin_server(name, [ToolInfo(name="t")])
        return lock(path)

    monkeypatch.setattr(pinning, "_file_lock", late)
    code, out = _pin(home, "--clear", "'a'")
    assert code == 1 and "Two pins match" in out
    assert sorted(_store(home).pinned_servers()) == ["'a'", "a", "kept"]


def test_a_file_that_would_not_read_back_is_left_as_it_is(home: Path) -> None:
    pins = home / "pins.yaml"
    key = "\\U0010FFFF" * 110
    pins.write_text(f'servers:\n  ? "{key}"\n  : tools: {{}}\n  plain:\n    tools: {{}}\n')
    before = pins.read_bytes()
    assert len(_store(home).pinned_servers()) == 2
    _config(home, "new")
    for action in (["--clear", "plain"], []):
        code, out = _pin(home, *action)
        assert code == 1 and "left as it is" in out and pins.read_bytes() == before
    assert not list(home.glob("*.tmp"))


@pytest.mark.parametrize(
    ("args", "called"),
    [
        ([], ["kept", "valid"]),
        (["--server", "valid"], ["valid"]),
        (["--server", "twice"], []),
        (["--refresh", "kept", "--apply"], ["kept"]),
        (["--refresh", "twice", "--apply"], []),
        (["--refresh", "line\nbreak", "--apply"], []),
        (["--refresh", "rejected"], []),
        (["--config", ".claude.json", "--config-only"], ["valid", "twice", "rejected"]),
    ],
)
def test_no_server_is_started_that_is_then_skipped(
    home: Path, monkeypatch: pytest.MonkeyPatch, args: list[str], called: list[str]
) -> None:
    _config(home, "kept", "valid", "twice", "rejected", "line\nbreak")
    # A project's server is never started, so its unusable pin stops no other.
    config = json.loads((home / ".claude.json").read_text())
    config["projects"] = {"/p": {"mcpServers": {"z": {"command": "x"}}}}
    (home / ".claude.json").write_text(json.dumps(config))
    data = yaml.safe_load((home / "pins.yaml").read_text())
    data["servers"]["z"] = {"tools": {}, "pin_schema": 2}
    (home / "pins.yaml").write_text(yaml.safe_dump(data))
    (home / ".cursor").mkdir()
    others = {"twice": {"command": "y"}, "rejected": {"command": "x", "type": "websocket"}}
    (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": others}))
    calls: list[str] = []
    connect = ServerConnector.connect

    async def record(self: ServerConnector, srv: ServerConfig, **options: object) -> ServerAudit:
        calls.append(srv.name)
        return await connect(self, srv, **options)  # type: ignore[arg-type]

    monkeypatch.setattr(ServerConnector, "connect", record)
    assert _pin(home, *args)[0] == 0 and sorted(calls) == sorted(called)
    # A pin that cannot be written is refused before anything is started or written, too.
    if args and "kept" not in args:
        return
    before = (home / "pins.yaml").read_bytes()
    monkeypatch.setattr(pin_signing, "DEFAULT_SIGNING_KEY_PATH", home / "no key")
    calls.clear()
    assert _pin(home, *args)[0] == 1 and not calls and (home / "pins.yaml").read_bytes() == before
    data = yaml.safe_load(before)
    data["servers"]["kept"]["tools"] = {}
    (home / "pins.yaml").write_text(yaml.safe_dump(data))
    code, out = _pin(home, *args)
    assert not calls and "Pinned" not in out and "kept" in out and code == (0 if args else 1)


def test_the_pin_file_is_utf_8_in_every_locale(home: Path) -> None:
    code = (
        "import sys; from pathlib import Path; from mcp_audit.models import ToolInfo; "
        "from mcp_audit.pinning import PinStore; "
        "PinStore(Path(sys.argv[1]), trusted_keys_path=Path(sys.argv[1] + '.keys'), unsigned=True)"
        ".pin_server(chr(233), [ToolInfo(name='t')])"
    )
    latin = os.environ | {"LC_ALL": "en_US.ISO8859-1", "PYTHONUTF8": "0"}
    subprocess.run([sys.executable, "-c", code, str(home / "latin.yaml")], env=latin, check=True)
    assert PinStore(home / "latin.yaml").pinned_servers() == ["\u00e9"]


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
    checked = json.loads(_pin(home, "--refresh", "kept", "--json")[1])
    assert checked["baseline_verified"] is trusted and bool(checked["error"]) is not trusted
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


@pytest.mark.parametrize("authentic", [True, False])
def test_the_same_command_adds_a_trust_record_that_could_not_be_written(
    home: Path, monkeypatch: pytest.MonkeyPatch, authentic: bool
) -> None:
    pins, write = home / "pins.yaml", pin_signing._write_json
    _config(home, "new")

    def fail(*_: object) -> None:
        raise pin_signing.PinSigningError("disk full")

    monkeypatch.setattr(pin_signing, "_write_json", fail)
    assert _alone(home)[0] == 1 and "new" in _store(home).pinned_servers()
    if not authentic:
        data = yaml.safe_load(pins.read_text())
        data["servers"]["new"]["tools"]["other"]["hash"] = "0" * 64
        pins.write_text(yaml.safe_dump(data))
    before = pins.read_bytes()
    code, out = _alone(home)
    assert code == (1 if authentic else 0) and ("Run the same command again" in out) is authentic
    monkeypatch.setattr(pin_signing, "_write_json", write)
    assert _alone(home)[0] == 0 and pins.read_bytes() == before
    assert pin_signing.expected_servers(home / "trusted.json") == {"kept"} | ({"new"} if authentic else set())


def test_a_refused_rotation_changes_nothing(home: Path) -> None:
    data = yaml.safe_load((home / "pins.yaml").read_text())
    text = yaml.safe_dump(data).replace("\nservers:\n", '\nservers:\n  ? "KEY"\n  : tools: {}\n', 1)
    (home / "pins.yaml").write_text(text.replace("KEY", "\\U0010FFFF" * 110))
    store = _store(home)
    assert len(store.pinned_servers()) == 2 and store.baseline_trusted("kept")

    def files() -> dict[Path, bytes]:
        return {path: path.read_bytes() for path in home.rglob("*.[jkpy]*") if path.is_file()}

    before = files()
    with pytest.raises(pinning.PinRefusedError):
        store.rotate_key(grace_days=0)
    assert files() == before
    assert store.baseline_trusted("kept")


def test_a_rejected_entry_is_named_with_its_reason(home: Path) -> None:
    servers = {"bad": {"command": "x", "type": "websocket"}, "good": {"command": "x"}}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    for args, code in (([], 0), (["--server", "bad"], 1), (["--refresh", "bad", "--json"], 0)):
        assert _pin(home, *args)[0] == code and "unsupported transport" in _pin(home, *args)[1]
    assert sorted(_store(home).pinned_servers()) == ["good", "kept"]
