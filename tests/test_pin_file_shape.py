"""A pin file that is damaged, or behind a link that leads nowhere, is never taken for an empty one."""

from __future__ import annotations

import json
import os
import stat
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from click.testing import CliRunner, Result

from mcp_audit import cli, pin_signing
from mcp_audit.connector import ServerConnector
from mcp_audit.models import ServerAudit, ServerConfig, ToolInfo
from mcp_audit.pin_signing import PinSigningError, generate_keypair, signature_required, trust_key
from mcp_audit.pinning import PinFileError, PinStore

TOOL = ToolInfo(name="t")
GOOD = "good: {tools: {t: {hash: h, pinned_at: '2026-01-01T00:00:00+00:00'}}}"
DAMAGED = {
    "list": "[]",
    "text": "just text",
    "no servers": "pinned_at: '2026-01-01'",
    "servers null": "servers:",
    "servers list": "servers: []",
    "entry text": "servers: {example: wrong-shape}",
    "entry null": "servers: {example: }",
    "number as name": "servers: {5: {tools: {}}}",
    "tools list": "servers: {example: {tools: []}}",
    "tools null": "servers: {example: {tools: }}",
    "row text": "servers: {example: {tools: {t: wrong}}}",
    "snapshot list": "servers: {example: {tools: {t: {snapshot: []}}}}",
    "config text": "servers: {example: {tools: {}, config_snapshot: wrong}}",
    "config list": "servers: {example: {config_snapshot: []}}",
    "config args text": "servers: {example: {config_snapshot: {args: x}}}",
    "config hash number": "servers: {example: {config_snapshot: {artifact_hashes: {p: 1}}}}",
    "protocol list": "servers: {example: {protocol: []}}",
    "newer schema": "servers: {example: {pin_schema: 3}}",
    "hash number": "servers: {example: {tools: {t: {hash: 5}}}}",
    "description list": "servers: {example: {tools: {t: {snapshot: {description: []}}}}}",
    "schema text": "servers: {example: {tools: {t: {snapshot: {input_schema: x}}}}}",
    "icons text": "servers: {example: {tools: {t: {snapshot: {icons: [x]}}}}}",
    "annotations text": "servers: {example: {tools: {t: {snapshot: {annotations: x}}}}}",
    "servers twice": f"servers: {{{GOOD}}}\nservers: {{}}",
    "server twice": f"servers:\n  {GOOD}\n  {GOOD}",
    "tool twice": "servers: {example: {tools: {t: {hash: a}, 't': {hash: b}}}}",
    "good sibling": f"servers: {{{GOOD}, example: wrong-shape}}",
}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A made-up home with one configured server that answers without being started."""

    async def connect(self: ServerConnector, srv: ServerConfig, **_: object) -> ServerAudit:
        return ServerAudit(server=srv, connection_status="connected", tools=[TOOL])

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("mcp_audit.pinning.DEFAULT_PIN_PATH", tmp_path / "pins.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ServerConnector, "connect", connect)
    (tmp_path / ".claude.json").write_text(json.dumps({"mcpServers": {"example": {"command": "x"}}}))
    return tmp_path


def _run(*args: str) -> Result:
    return CliRunner().invoke(cli.main, list(args))


MAINTENANCE = [["--status"], ["--stale"], ["--clear-stale"], ["--refresh", "example"]]
WRITES = [
    [],
    ["--server", "example"],
    ["--clear", "good"],
    ["--refresh", "example", "--apply"],
    ["rotate-key"],
]


@pytest.mark.parametrize("text", DAMAGED.values(), ids=DAMAGED)
def test_a_damaged_pin_file_is_refused_and_kept(home: Path, text: str) -> None:
    pins = home / "pins.yaml"
    pins.write_text(text)
    assert PinStore(path=pins).read_error
    for action in [*MAINTENANCE, *([a, "--json"] for [a] in MAINTENANCE[:3]), *WRITES]:
        result = _run("pin", "--pin-file", str(pins), *action)
        assert result.exit_code == 1 and "pins.yaml" in result.stderr.replace("\n", ""), (
            action,
            result.output,
        )
        assert result.stdout == "" and "wrong" not in result.stderr
        assert pins.read_text() == text
    with pytest.raises(PinFileError):
        PinStore(path=pins).pin_server("example", [TOOL])
    with pytest.raises(PinFileError):
        PinStore(path=pins).remove_server("good")


@pytest.mark.parametrize("text", ["", "# nothing pinned yet\n", "{}", "servers: {}"])
def test_an_empty_pin_file_is_an_empty_store(home: Path, text: str) -> None:
    pins = home / "pins.yaml"
    pins.write_text(text)
    result = _run("pin", "--status", "--json")
    assert result.exit_code == 0 and json.loads(result.stdout)["server_count"] == 0
    PinStore(path=pins).pin_server("example", [TOOL])
    assert PinStore(path=pins).tool_count("example") == 1


@pytest.mark.parametrize(
    "entry",
    [
        "{}",
        "{tools: {}}",
        "{tools: {t: {hash: h, pinned_at: '2026-01-01T00:00:00+00:00'}}}",
        "{tools: {t: {hash: h, snapshot: {description: d}}}, config_snapshot: }",
        "{pin_schema: 2, protocol: {era: unknown}, tools: {t: {pin_schema: 2, hash: h}}}",
    ],
)
def test_older_entries_still_load(home: Path, entry: str) -> None:
    (home / "pins.yaml").write_text(f"servers: {{example: {entry}}}")
    store = PinStore(path=home / "pins.yaml")
    assert store.read_error is None and store.pinned_servers() == ["example"]
    assert _run("pin", "--status").exit_code == 0


@pytest.mark.parametrize("damage", ["[]", DAMAGED["good sibling"], "link"])
def test_scans_say_that_the_pin_file_was_not_read(home: Path, damage: str) -> None:
    if damage == "link":
        (home / "pins.yaml").symlink_to(home / "unplugged" / "pins.yaml")
    else:
        (home / "pins.yaml").write_text(damage)
    result = _run("check", "--connect-all", "--pin-check", "--escalation-check", "--json")
    warnings = json.loads(result.stdout)["warnings"]
    codes = {(w["code"], w["check"]) for w in warnings}
    assert {("pin_baseline_corrupted", "pin_check"), ("pin_baseline_corrupted", "escalation_check")} <= codes
    assert "pin_baseline_missing" not in {code for code, _ in codes}
    for action in (["check", "--connect-all", "--pin-check"], ["scan", "--pin-check", "--skip-connect"]):
        text = " ".join(_run(*action).output.split())
        assert "--pin-check: pin baseline file" in text and "could not be parsed" in text, action


def test_watch_says_that_the_pin_file_was_not_read(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def no_changes(*paths: str) -> AsyncIterator[object]:
        for path in paths[:0]:
            yield path

    monkeypatch.setitem(sys.modules, "watchfiles", SimpleNamespace(awatch=no_changes))
    (home / "pins.yaml").write_text("[]")
    assert "pin baseline file" in " ".join(_run("watch").output.split())


@pytest.mark.parametrize("where", ["file", "folder"])
def test_a_link_that_leads_nowhere_is_not_a_new_store(home: Path, where: str) -> None:
    link = home / "linked"
    target = home / "unplugged" / "there"
    link.symlink_to(target)
    pins = link if where == "file" else link / "pins.yaml"
    for action in [*MAINTENANCE, *WRITES]:
        result = _run("pin", "--pin-file", str(pins), *action)
        assert result.exit_code == 1 and "leads nowhere" in " ".join(result.stderr.split()), (
            action,
            result.output,
        )
        assert link.is_symlink() and not target.parent.exists()
    with pytest.raises(PinFileError):
        PinStore(path=pins).pin_server("example", [TOOL])
    assert not target.parent.exists()


def test_a_lock_file_that_is_a_link_is_refused(home: Path) -> None:
    other = home / "other.txt"
    other.write_text("mine")
    for target in (other, home / "nowhere"):
        lock = (home / "pins.yaml").with_suffix(".yaml.lock")
        lock.symlink_to(target)
        result = _run("pin", "--clear", "example")
        assert result.exit_code == 1 and "lock file" in " ".join(result.stderr.split())
        assert other.read_text() == "mine" and not (home / "nowhere").exists()
        lock.unlink()


def test_trusted_keys_behind_a_dead_link_are_not_no_keys(home: Path) -> None:
    folder = home / "audit"
    folder.symlink_to(home / "unplugged", target_is_directory=True)
    keys = folder / "trusted.json"
    with pytest.raises(PinSigningError, match="leads nowhere"):
        signature_required("example", keys)
    with pytest.raises(PinSigningError, match="leads nowhere"):
        trust_key("00" * 32, keys)
    store = PinStore(path=home / "pins.yaml", trusted_keys_path=keys)
    with pytest.raises(PinSigningError):
        store.pin_server("example", [TOOL])
    assert not (home / "pins.yaml").exists() and folder.is_symlink()
    PinStore(path=home / "pins.yaml").pin_server("example", [TOOL])
    with pytest.raises(PinSigningError):
        PinStore(path=home / "pins.yaml", trusted_keys_path=keys).remove_server("example")
    assert PinStore(path=home / "pins.yaml").pinned_servers() == ["example"]


def test_a_linked_pin_file_is_read_but_not_written(home: Path) -> None:
    real = home / "dotfiles" / "pins.yaml"
    PinStore(path=real).pin_server("example", [TOOL])
    before = real.read_bytes()
    link = home / "pins.yaml"
    link.symlink_to(real)
    assert json.loads(_run("pin", "--status", "--json").stdout)["server_count"] == 1
    for action in WRITES:
        result = _run("pin", *action)
        text = "".join(result.stderr.split())
        assert result.exit_code == 1 and "Use--pin-file" + str(real.resolve()) in text, action
    assert link.is_symlink() and real.read_bytes() == before


def test_a_folder_link_moved_during_a_write_changes_only_the_file_that_was_loaded(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("one", "two"):
        PinStore(path=home / name / "pins.yaml").pin_server(name, [TOOL])
    folder = home / "current"
    folder.symlink_to(home / "one")
    before = (home / "two" / "pins.yaml").read_bytes()
    write = PinStore._write

    def write_after_the_move(store: PinStore) -> None:
        folder.unlink()
        folder.symlink_to(home / "two")
        write(store)

    monkeypatch.setattr(PinStore, "_write", write_after_the_move)
    PinStore(path=folder / "pins.yaml").pin_server("example", [TOOL])
    assert (home / "two" / "pins.yaml").read_bytes() == before
    assert set(PinStore(path=home / "one" / "pins.yaml").pinned_servers()) == {"one", "example"}


@pytest.mark.parametrize("fails", [False, True])
def test_a_write_removes_no_file_but_its_own(
    home: Path, monkeypatch: pytest.MonkeyPatch, fails: bool
) -> None:
    pins = home / "pins.yaml"
    pins.write_text("servers: {}")
    pins.chmod(0o600)
    other = home / "pins.yaml.tmp"
    other.write_text("mine")
    before = {path.name for path in home.iterdir()} | {"pins.yaml.lock"}
    if fails:
        monkeypatch.setattr(os, "replace", Mock(side_effect=PermissionError))
        with pytest.raises(PinFileError):
            PinStore(path=pins).pin_server("example", [TOOL])
    else:
        PinStore(path=pins).pin_server("example", [TOOL])
    assert {path.name for path in home.iterdir()} == before and other.read_text() == "mine"
    assert stat.S_IMODE(pins.stat().st_mode) == 0o600
    if not fails:
        PinStore(path=home / "new.yaml").pin_server("example", [TOOL])
        assert stat.S_IMODE((home / "new.yaml").stat().st_mode) == 0o600


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a FIFO")
@pytest.mark.parametrize("kind", ["fifo", "device", "folder"])
def test_only_a_regular_file_is_read(home: Path, kind: str) -> None:
    pins = home / "pins.yaml"
    if kind == "fifo":
        os.mkfifo(pins)
    elif kind == "device":
        pins.symlink_to(os.devnull)
    else:
        pins.mkdir()
    for action in (["--status"], ["--stale"], [], ["--clear", "example"]):
        result = _run("pin", *action)
        assert result.exit_code == 1 and "pins.yaml" in result.stderr.replace("\n", ""), action
    assert pins.is_symlink() if kind == "device" else pins.exists()


@pytest.mark.parametrize("trusted_key", [False, True])
@pytest.mark.parametrize(
    "text",
    [
        "servers: {example: 5}",
        "servers: {example: {tools: {}}, other: 5}",
        "[]",
        "{unclosed: [",
        "servers: []",
    ],
)
def test_a_requested_pin_check_fails_when_the_pin_file_is_damaged(
    home: Path, text: str, trusted_key: bool
) -> None:
    """3.0.0 ended with 2 for a damaged entry, and for a damaged file once a key was trusted."""
    if trusted_key:
        generate_keypair(home / "keys", pin_signing.DEFAULT_TRUSTED_KEYS_PATH)
    (home / "pins.yaml").write_text(text)
    for flags in (["--connect-all", "--pin-check"], ["--pin-check"], ["--escalation-check"]):
        result = _run("check", *flags, "--json", "--pin-file", str(home / "pins.yaml"))
        report = json.loads(result.stdout)
        assert len(report["audits"]) == 1 and result.exit_code == 2, flags
        assert {w["code"] for w in report["warnings"]} >= {"pin_baseline_corrupted", "pin_baseline_withheld"}
        assert report["audits"][0]["pin_integrity_findings"]
    assert _run("check", "--connect-all", "--json").exit_code == 0
    policy = home / "policy.yaml"
    policy.write_text("fail_on: {pin_integrity: true}\n")
    assert _run("check", "--policy", str(policy)).exit_code == 2


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root may write everywhere")
def test_a_folder_that_may_not_be_written_gives_a_message(home: Path) -> None:
    folder = home / "readonly"
    folder.mkdir()
    pins = folder / "pins.yaml"
    PinStore(path=pins).pin_server("example", [TOOL])
    before = pins.read_bytes()
    folder.chmod(0o500)
    try:
        result = _run("pin", "--clear", "example", "--pin-file", str(pins))
    finally:
        folder.chmod(0o700)
    assert result.exit_code == 1 and "cannot be written" in " ".join(result.stderr.split())
    assert pins.read_bytes() == before


@pytest.mark.skipif(not hasattr(os, "fchown"), reason="needs POSIX groups")
def test_writing_keeps_the_group_or_takes_its_access(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "pins.yaml"
    PinStore(path=path).pin_server("a", [ToolInfo(name="t")])
    others = [group for group in os.getgroups() if group != path.stat().st_gid]
    if not others:
        pytest.skip("this user is in one group only")
    os.chown(path, -1, others[0])
    path.chmod(0o640)
    PinStore(path=path).pin_server("b", [ToolInfo(name="t")])
    assert path.stat().st_gid == others[0] and path.stat().st_mode & 0o777 == 0o640

    def refuse(*_: object) -> None:
        raise PermissionError

    monkeypatch.setattr(os, "fchown", refuse)
    PinStore(path=path).pin_server("c", [ToolInfo(name="t")])
    kept = path.stat().st_gid == others[0]  # depends on how the system gives new files a group
    assert path.stat().st_mode & 0o777 == (0o640 if kept else 0o600)
    assert set(PinStore(path=path).pinned_servers()) == {"a", "b", "c"}
