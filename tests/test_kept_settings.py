"""Client settings stay as they are at every place that writes where the user says.

All homes, settings and servers here are made up.
"""

from __future__ import annotations

import ast
import importlib
import json
import os
import sys
from pathlib import Path

import click
import pytest
import yaml
from click.testing import CliRunner, Result

from mcp_audit.cli import main

ROOT = Path(__file__).resolve().parents[1]
SETTINGS = '{"mcpServers": {"kept": {"command": "made-up"}}}'
KINDS = ["itself", "link", "hard link", "linked folder"]
SCAN = ["--config", "one.json", "--config-only"]
PIN = ["pin", *SCAN, "--unsigned", "--pin-file"]


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "own-home"
    for folder in (".claude", "work"):
        (home / folder).mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(home / "work")
    for path in (".claude.json", ".claude/settings.json"):
        (home / path).write_text(SETTINGS, encoding="utf-8")
    server = {"command": sys.executable, "args": [str(ROOT / "tests/fixtures/mock_server.py")]}
    Path("one.json").write_text(json.dumps({"mcpServers": {"a": server}}), encoding="utf-8")
    return home


def _output(home: Path, kind: str, name: str = "report.json") -> Path:
    path = home / "work" / name
    if kind == "itself":
        return home / ".claude.json"
    if kind == "link":
        path.symlink_to(home / ".claude.json")
    elif kind == "hard link":
        path.hardlink_to(home / ".claude.json")
    else:
        (home / "work/d").symlink_to(home / ".claude", target_is_directory=True)
        return home / "work/d/settings.json"
    return path


def _kept(home: Path) -> bool:
    files = [home / ".claude.json", home / ".claude/settings.json"]
    return [file.read_text(encoding="utf-8") for file in files] == [SETTINGS, SETTINGS]


def _run(*args: object) -> Result:
    result = CliRunner().invoke(main, [str(arg) for arg in args])
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    return result


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize(
    "command",
    [
        PIN,
        ["baseline", *PIN],
        [*PIN[:-1], "--refresh", "a", "--apply", "--pin-file"],
        ["check", *SCAN, "--skip-connect", "--card"],
        ["checkup", "--config", "one.json", "--card"],
        ["inspect", "--config", "one.json", "--output-json"],
    ],
    ids=lambda command: " ".join(command[:1] + command[-1:]),
)
def test_no_command_writes_over_settings(home: Path, command: list[str], kind: str) -> None:
    result = _run(*command, _output(home, kind))
    assert result.exit_code == 2, result.output
    assert _kept(home)


@pytest.mark.parametrize("kind", ["link", "hard link"])
@pytest.mark.parametrize("ending", ["yaml.tmp", "yaml.lock"])
def test_a_file_beside_the_pin_file_is_not_written_through(home: Path, ending: str, kind: str) -> None:
    """Such a link can come with a project that somebody else made."""
    _output(home, kind, f"pins.{ending}")
    result = _run(*PIN, "pins.yaml")
    assert _kept(home)
    if ending == "yaml.lock" and kind == "link":
        assert result.exit_code == 1 and "No pins were changed" in " ".join(result.output.split())
        assert not Path("pins.yaml").exists()
    else:
        assert result.exit_code == 0, result.output
        assert "a" in yaml.safe_load(Path("pins.yaml").read_text(encoding="utf-8"))["servers"]


def test_a_failed_pin_write_leaves_the_old_pins_and_nothing_else(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _run(*PIN, "pins.yaml").exit_code == 0
    before, names = Path("pins.yaml").read_bytes(), sorted(os.listdir())

    def full(*_: object, **__: object) -> None:
        raise OSError(28, "made up: disk full")

    monkeypatch.setattr("mcp_audit.pinning.os.replace", full)
    with pytest.raises(OSError, match="disk full"):
        CliRunner().invoke(main, [*PIN, "pins.yaml"], catch_exceptions=False)
    assert Path("pins.yaml").read_bytes() == before and sorted(os.listdir()) == names


@pytest.mark.parametrize("place", [".claude/pins.yaml", ".codex/p.yml", ".vscode/pins.yaml"])
def test_pins_in_a_client_folder_keep_working(home: Path, place: str) -> None:
    for command in (PIN, PIN, ["pin", "--status", "--pin-file"], ["pin", "--clear", "a", "--pin-file"], PIN):
        result = _run(*command, home / place)
        assert result.exit_code == 0, result.output
    assert "a" in yaml.safe_load((home / place).read_text(encoding="utf-8"))["servers"]


@pytest.mark.parametrize("name", ["pins.json", "pins", "old.toml", "mcp.json"])
def test_an_existing_pin_file_is_known_by_what_it_holds(home: Path, name: str) -> None:
    place = home / ".cursor" / name
    place.parent.mkdir()
    assert _run(*PIN, "pins.yaml").exit_code == 0
    Path("pins.yaml").rename(place)
    result = _run(*PIN, place)
    # Cursor's own place for settings stays closed, whatever is in it.
    assert result.exit_code == (2 if name == "mcp.json" else 0), result.output


def test_a_damaged_pin_file_in_a_client_folder_can_be_cleared(home: Path) -> None:
    place = home / ".claude/pins.yaml"
    assert _run(*PIN, place).exit_code == 0
    damaged = yaml.safe_load(place.read_text(encoding="utf-8"))
    del next(iter(damaged["servers"]["a"]["tools"].values()))["hash"]
    place.write_text(yaml.safe_dump(damaged), encoding="utf-8")
    assert _run("pin", "--clear", "a", "--pin-file", place).exit_code == 0
    place.write_text("servers: [", encoding="utf-8")
    result = _run(*PIN, place)
    assert result.exit_code == 1 and "cannot parse pin file" in " ".join(result.output.split())


def test_a_pin_file_of_version_1_is_known_too(home: Path) -> None:
    from mcp_audit.pinning import holds_only_pins

    assert holds_only_pins(ROOT / "tests/fixtures/pinning/legacy-v1.yaml")


@pytest.mark.parametrize(
    "text",
    [
        "",
        "{}",
        "servers: {}",
        "servers: [",
        "servers: 1\npin_schema: 2",
        '{"servers": {"a": {"command": "made-up"}}}',
        '{"servers": {"a": {"command": "made-up", "tools": {}}}, "inputs": []}',
        '{"servers": {"a": {"command": "made-up", "tools": {"b": true}}}}',
        '{"servers": {"a": {"command": "made-up", "tools": {}}}, "pin_schema": 2}',
        '{"servers": {"a": {"url": "https://host.example.test", "tools": {}}}}',
    ],
)
def test_settings_are_not_taken_for_pins(home: Path, text: str) -> None:
    place = home / ".cursor/other.json"
    place.parent.mkdir()
    place.write_text(text, encoding="utf-8")
    result = _run(*PIN, place)
    assert result.exit_code == 2 and place.read_text(encoding="utf-8") == text, result.output


def test_the_config_that_is_read_is_no_pin_file(home: Path) -> None:
    Path("second").hardlink_to("one.json")
    Path("link").symlink_to("one.json")
    before = Path("one.json").read_bytes()
    for name in ("one.json", "./one.json", "second", "link"):
        result = _run(*PIN, name)
        assert result.exit_code == 2 and Path("one.json").read_bytes() == before, result.output


def test_a_link_as_pin_file_leads_to_pins_or_to_nothing(home: Path) -> None:
    (home / "hosts.yml").write_text("host.example.test:\n  token: made-up-token\n", encoding="utf-8")
    Path("pins.yaml").symlink_to(home / "hosts.yml")
    result = _run(*PIN, "pins.yaml")
    assert result.exit_code == 2 and Path("pins.yaml").is_symlink(), result.output
    # Somebody's own link to the pins they keep elsewhere.
    assert _run(*PIN, home / "kept.yaml").exit_code == 0
    Path("mine.yaml").symlink_to(home / "kept.yaml")
    for command in (["pin", "--status", "--pin-file"], PIN):
        result = _run(*command, "mine.yaml")
        assert result.exit_code == 0, result.output


def test_a_long_pin_file_name_still_works(home: Path) -> None:
    name = "p" * 240 + ".yaml"
    for _ in range(2):
        assert _run(*PIN, name).exit_code == 0
    assert sorted(os.listdir()) == ["one.json", name, name + ".lock"]


@pytest.mark.parametrize("target", ["made-up-key", "not-there-yet"])
@pytest.mark.parametrize("given", [[], ["--card", "checkup.html"], ["--card", "./checkup.html"]])
def test_the_usual_card_is_not_written_through_a_link(home: Path, given: list[str], target: str) -> None:
    place = home / target
    if target == "made-up-key":
        place.write_text("made up, must stay", encoding="utf-8")
    Path("checkup.html").symlink_to(place)
    result = _run("checkup", "--config", "one.json", *given)
    assert result.exit_code == 2 and "is a link" in " ".join(result.output.split()), result.output
    assert (place.read_text(encoding="utf-8") if place.exists() else None) == (
        "made up, must stay" if target == "made-up-key" else None
    )
    Path("checkup.html").unlink()
    assert _run("checkup", "--config", "one.json", *given).exit_code == 0
    Path("own.html").symlink_to(home / "elsewhere.html")
    assert _run("checkup", "--config", "one.json", "--card", "own.html").exit_code == 0
    assert (home / "elsewhere.html").exists()


def test_a_new_pin_file_never_gets_a_settings_name(home: Path) -> None:
    for place in (".claude/new.json", ".codex/config.toml", "work/.mcp.json", ".cursor/mcp.json"):
        result = _run(*PIN, home / place)
        assert result.exit_code == 2 and not (home / place).exists(), result.output


_CAPSULE = "distributions/proof/src/proof_before_action/proof_capsule.py"
LABS = "mcp_audit_labs"


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize(
    ("module", "group", "sample", "flag"),
    [
        ("agent_ui_cli", "agent_ui", "agent_ui/mcpui001-authority-negative.json", "--json"),
        ("agent_ui_cli", "agent_ui", "agent_ui/mcpui001-authority-negative.json", "--html"),
        ("oauth_transcript_cli", "oauth_transcript", "oauth_transcript/mcpoauth000-negative.json", "--sarif"),
    ],
)
def test_a_forced_lab_report_keeps_settings(
    home: Path, module: str, group: str, sample: str, flag: str, kind: str
) -> None:
    Path("input.json").write_bytes((ROOT / "tests/fixtures" / sample).read_bytes())
    command = getattr(importlib.import_module(f"{LABS}.{module}"), group)
    output = str(_output(home, kind))
    result = CliRunner().invoke(command, ["scan", "input.json", flag, output, "--force"])
    assert result.exit_code == 2, result.output
    assert _kept(home)


@pytest.mark.parametrize("name", ["diff.json", "diff.html"])
@pytest.mark.parametrize("folder", [".claude", "work/d", "Claude Extensions Settings"])
def test_trust_diff_deletes_nothing_in_a_folder_of_settings(home: Path, folder: str, name: str) -> None:
    from mcp_audit.trust.diff_cli import trust_diff

    place = home / folder
    if folder == "work/d":
        (home / "work/link").symlink_to(home, target_is_directory=True)
        place = home / "work/link/.claude"
    place.mkdir(exist_ok=True)
    (place / name).write_text(SETTINGS, encoding="utf-8")
    args = ["npm:made-up", "1.0.0", "1.0.1", "--registry-url", "https://127.0.0.1:9", "--out", str(place)]
    result = CliRunner().invoke(trust_diff, args)
    assert result.exit_code == 2, result.output
    assert (place / name).read_text(encoding="utf-8") == SETTINGS


# Every function that changes a file, and what keeps settings safe there. A new one fails the test below
# until somebody has looked at it: does the user name the place, and is it checked as the others are?
WRITERS = {
    "checked before the scan by validate_artifact_paths and refuse_hard_links": """
        check_cli.check check_cli.inspect report._render_redacted_json report._stage_redacted_json
        skillscan_cli._write_report watcher._atomic_write_text""",
    "checked by refuse_settings_as_pin_file; the files beside it are never followed": """
        pinning._file_lock pinning._write""",
    "checked by refuse_client_configs, and by refuse_hard_links where it replaces a file": """
        _artifacts._stage_artifact _artifacts._rollback_created_artifacts _artifacts._write_artifacts
        cli._put diff_cli.__enter__""",
    "writes only into an empty folder, or one that it marked as its own": """
        proof_capsule.export_capsule evidence_enforcement._atomic_write
        evidence_enforcement._fixture_state_lock evidence_enforcement._remove_managed_file""",
    "moves a file only if it is a private key of its own, and the key store has a fixed place": """
        pin_signing.generate_keypair pin_signing.rotate_key pin_signing._create_keypair
        pin_signing._write_new_file pin_signing._trusted_store_lock pin_signing._write_json""",
    "serve --install: adds its entry to the settings, which is what it is for": "server._install_to_config",
    "its own temporary folder, a pipe or memory": """
        connector._capture_stderr observe.__init__ observe.close local._tar sandbox.sink_context
        session.observe_stdio safeforge_runtime.run_safeforge_pipeline safeforge_runtime._execute_runtime
        safeforge_runtime._run_sandboxed proof_observer._copy_open_repository_file
        proof_observer._extract_observation_archive proof_observer._run_bounded_archive
        proof_observer._cleanup_local_root""",
}


def _writes(call: ast.Call, around: str) -> bool:
    name = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")
    text = ast.unparse(call)
    if name in {"open", "fdopen"}:
        if text.startswith("os.open("):
            return any(flag in around for flag in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND"))
        modes = [
            a.value for a in [*call.args, *(k.value for k in call.keywords)] if isinstance(a, ast.Constant)
        ]
        return any(isinstance(m, str) and m[:1] in set("wax") and len(m) < 4 for m in modes)
    if name in {"replace", "link", "remove", "unlink", "rename"}:
        moved = isinstance(call.func, ast.Attribute) and len(call.args) == 1 and not call.keywords
        return text.startswith("os.") or name in {"unlink", "rename"} or (name == "replace" and moved)
    return name in {
        *("write_text", "write_bytes", "touch", "truncate", "symlink_to", "hardlink_to", "rmtree"),
        *("copy2", "copyfile", "copytree", "move", "urlretrieve", "extractall", "FileHandler", "mkstemp"),
    }


def test_every_place_that_changes_a_file_was_looked_at() -> None:
    found = set()
    for file in [*ROOT.glob("src/**/*.py"), *ROOT.glob("distributions/*/src/**/*.py")]:
        for function in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
                calls = [node for node in ast.walk(function) if isinstance(node, ast.Call)]
                if any(_writes(call, ast.unparse(function)) for call in calls):
                    found.add(f"{file.stem}.{function.name}")
    assert found == set(" ".join(WRITERS.values()).split())


def test_every_output_with_a_name_of_its_own_was_looked_at() -> None:
    """Such a name can be prepared as a link in a folder that somebody else made."""
    found = set()

    def walk(command: click.Command, name: str, context: click.Context) -> None:
        for option in command.params:
            usual = option.get_default(context)
            if isinstance(usual, Path) or (isinstance(option.type, click.Path) and isinstance(usual, str)):
                found.add(f"{name} {option.opts[0]}".strip())
        if isinstance(command, click.Group):
            for inner in command.list_commands(context):
                child = command.get_command(context, inner)
                assert child is not None, inner
                walk(child, f"{name} {inner}".strip(), click.Context(child, parent=context))

    walk(main, "", click.Context(main))
    assert found == {"checkup --card"}
    relative = set()
    for file in [*ROOT.glob("src/**/*.py"), *ROOT.glob("distributions/*/src/**/*.py")]:
        for call in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if isinstance(call, ast.Call) and getattr(call.func, "id", "") == "Path" and call.args:
                first = call.args[0]
                if (
                    isinstance(first, ast.Constant)
                    and isinstance(first.value, str)
                    and first.value[:1] != "/"
                ):
                    relative.add(first.value)
    # The card; folders that are refused if they are a link; and two that are only read or compared.
    assert relative == {"checkup.html", "mcp-audit-trust", "mcp-audit-trust-diff", ".", _CAPSULE}
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    assert {k for k, v in action["inputs"].items() if "." in str(v.get("default", ""))[1:]} == {"sarif"}
