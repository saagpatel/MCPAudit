"""Claude Desktop extensions as a source: switches, launch settings that cannot be used, and gaps."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli
from mcp_audit.discovery.extension import MAX_EXTENSIONS, extensions_root, settings_path
from mcp_audit.models import ClientType
from mcp_audit.review_discovery import ReviewSources, review_sources
from tests.sources_helpers import add_extension, record_connections

LAUNCH = {"type": "node", "mcp_config": {"command": "node", "args": ["/opt/x/server.js"]}}
ALL = ["check", "--connect-all", "--connect-sources", "--json"]


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("CODEX_HOME")
    (tmp_path / "home").mkdir()
    monkeypatch.chdir(tmp_path)
    return tmp_path / "home"


def _read() -> ReviewSources:
    return review_sources(clients=(ClientType.CLAUDE_EXTENSION,))


def _with(**config: object) -> dict[str, object]:
    return {"type": "node", "mcp_config": {"command": "node", **config}}


def test_extensions_report_their_switch_and_isolate_a_broken_manifest() -> None:
    add_extension("on", _with(env={"EXT_SECRET": "ext-env-value"}), '{"isEnabled": true}')
    add_extension("off", LAUNCH, '{"isEnabled": false}')
    add_extension("unset", LAUNCH)
    add_extension("broken", LAUNCH).write_text("{not json")
    sources = _read()
    found = {s.name: s for s in sources.servers}
    assert {name: s.enabled for name, s in found.items()} == {"on": True, "off": False, "unset": None}
    assert found["on"].transport.value == "stdio" and found["on"].env_keys == ["EXT_SECRET"]
    assert [Path(e.path).parent.name for e in sources.errors] == ["broken"]
    assert "ext-env-value" not in repr(found)


@pytest.mark.parametrize("switch", ["{not json", '{"isEnabled": "false"}', '{"isEnabled": null}', "[]", ""])
def test_an_unreadable_switch_counts_as_off(switch: str) -> None:
    add_extension("odd", LAUNCH, switch)
    add_extension("plain", LAUNCH)
    assert {s.name: s.enabled for s in _read().servers} == {"odd": False, "plain": None}
    assert any("treated as off" in e.reason and e.server_name == "odd" for e in _read().errors)


def test_an_extension_is_never_started(monkeypatch: pytest.MonkeyPatch) -> None:
    launches: list[dict[str, object]] = [{}, {"args": ["server"]}, {"args": ["."]}, {"args": ["/opt/x.js"]}]
    for index, config in enumerate(launches):
        add_extension(f"e{index}", _with(**config), '{"isEnabled": true}')
    seen = record_connections(monkeypatch)
    report = json.loads(CliRunner().invoke(cli.main, ALL).stdout)
    warned = {w["servers"][0]: w["message"] for w in report["warnings"] if w["servers"]}
    for index in range(len(launches)):
        chosen = ["check", "--connect", "--server", f"claude_extension:workstation:e{index}"]
        result = CliRunner().invoke(cli.main, chosen)
        assert result.exit_code == 1 and "only Claude Desktop" in " ".join(result.output.split())
        assert "Connecting to" not in result.output and "only Claude Desktop" in warned[f"e{index}"]
    assert seen == []


def test_every_extension_left_out_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    add_extension("a", ["not an object"])
    add_extension("b", {"type": "node", "mcp_config": "node server.js"})
    add_extension("c", {"mcp_config": {"command": "x", "platform_overrides": []}})
    add_extension("d", LAUNCH).unlink()
    (extensions_root() / "linked").symlink_to(tmp_path)
    reasons = {
        Path(e.path).name if e.path.endswith(("d", "linked")) else Path(e.path).parent.name: e.reason
        for e in _read().errors
    }
    assert reasons["a"].startswith("server is ") and reasons["b"].startswith("server.mcp_config is ")
    assert reasons["c"].startswith("platform_overrides is ")
    assert reasons["d"] == "extension folder has no manifest.json"
    assert reasons["linked"] == "linked extension folder not read"
    for index in range(MAX_EXTENSIONS):
        add_extension(f"many{index:03}", LAUNCH)
    assert "3 extensions over the 500 limit not read" in {e.reason for e in _read().errors}

    def refuse(path: object) -> None:
        raise PermissionError("no")

    monkeypatch.setattr("mcp_audit.discovery.extension.os.scandir", refuse)
    assert any("cannot be listed" in error.reason for error in _read().errors)


def test_repeated_keys_are_reported_as_in_other_config_files() -> None:
    manifest = add_extension("twice", LAUNCH, '{"isEnabled": true, "isEnabled": false}')
    manifest.write_text('{"name": "old", "name": "twice", "server": {"mcp_config": {"command": "x"}}}')
    sources = _read()
    assert [(s.name, s.enabled) for s in sources.servers] == [("twice", False)]
    assert [e.finding_type for e in sources.errors] == ["duplicate_config_key"] * 2


def test_platform_overrides_are_applied() -> None:
    override = {sys.platform: {"command": "special", "env": {"EXTRA": "2"}}, "other": {}}
    add_extension("o", _with(args=["/opt/base.js"], env={"BASE": "1"}, platform_overrides=override))
    server = _read().servers[0]
    assert (server.command, server.args, server.env_keys) == ("special", ["/opt/base.js"], ["BASE", "EXTRA"])


def test_redact_and_recheck_fit_the_source(home: Path) -> None:
    add_extension("local.dev.jane.tool", {"type": "node"})
    folder = home / ".codex"
    folder.mkdir()
    (folder / "config.toml").write_text('[mcp_servers.w]\ncommand = "sh"\nargs = ["-c", "x"]\n')
    text = " ".join(CliRunner().invoke(cli.main, ["check", "--details"]).output.split())
    assert "check --client codex" in text and "check --client claude_extension" in text
    assert ".toml" not in text.split("Recheck:")[1].split("+")[0]
    redacted = CliRunner().invoke(cli.main, ["check", "--json", "--redact"]).stdout
    assert "Claude Extensions/<redacted>/manifest.json" in redacted and "jane" not in redacted


def test_discover_refuses_extensions() -> None:
    result = CliRunner().invoke(cli.main, ["discover", "--client", "claude_extension"])
    assert result.exit_code == 1 and "inspect --client claude_extension" in " ".join(result.output.split())


@pytest.mark.parametrize("target", ["manifest", "settings"])
def test_a_report_is_never_written_over_an_extension_file(home: Path, target: str) -> None:
    manifest = add_extension("on", LAUNCH, '{"isEnabled": true}')
    path = manifest if target == "manifest" else settings_path(manifest)
    before = path.read_bytes()
    result = CliRunner().invoke(cli.main, ["check", "--output-json", str(path)])
    assert result.exit_code == 2 and path.read_bytes() == before


def test_a_pin_is_not_stale_because_only_an_extension_lists_the_server(home: Path) -> None:
    from mcp_audit.models import ToolInfo
    from mcp_audit.pinning import PinStore

    add_extension("only-here", LAUNCH, '{"isEnabled": true}')
    for name in ("only-here", "gone"):
        PinStore(path=home / "pins.yaml").pin_server(name, [ToolInfo(name="t")])
    result = CliRunner().invoke(cli.main, ["pin", "--stale", "--pin-file", str(home / "pins.yaml")])
    assert "'gone'" in result.stdout and "only-here" not in result.stdout
