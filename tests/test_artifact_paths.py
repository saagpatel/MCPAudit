"""Fixture-only regressions for destructive CLI artifact path aliases."""

import itertools
import json
import os
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

from mcp_audit.artifact_paths import refuse_hard_links, validate_artifact_paths
from mcp_audit.cli import main
from mcp_audit.discovery import _DISCOVERERS
from mcp_audit.discovery.cursor import CursorDiscoverer
from mcp_audit.discovery.extension import extensions_root
from mcp_audit.trust.cli import _outputs
from mcp_audit.watcher import _validate_watch_outputs

CONFIG_PATHS = {client: client.config_paths for client in _DISCOVERERS.values()}
SANDBOX = Path(__file__).resolve().parents[1] / "examples/sandbox/fixtures/synthetic-mcp-config.json"
FLAGS = {"check": ("--output-json", "--sarif", "--html")}
OUTPUT_CASES = [(command, flag) for command, flags in FLAGS.items() for flag in flags]
PAIR_CASES = [
    (command, first, second)
    for command, flags in FLAGS.items()
    for first, second in itertools.combinations(flags, 2)
]


@pytest.fixture(autouse=True)
def isolated_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)
    for discoverer in _DISCOVERERS.values():
        monkeypatch.setattr(discoverer, "config_paths", lambda self: [])


def _inputs(tmp_path: Path) -> tuple[Path, Path, Path]:
    config = tmp_path / "synthetic.json"
    config.write_bytes(SANDBOX.read_bytes())
    policy = tmp_path / "policy.yaml"
    policy.write_text("max_risk: 10\n", encoding="utf-8")
    override = tmp_path / "override.yaml"
    override.write_text("{}\n", encoding="utf-8")
    return config, policy, override


def _args(command: str, config: Path, policy: Path, override: Path) -> list[str]:
    args = [command, "--config", str(config), "--policy", str(policy)]
    if command == "check":
        args.extend(["--config-only", "--skip-connect", "--override-config", str(override)])
    return args


def _alias(source: Path, destination: Path, kind: str) -> Path:
    if kind == "direct":
        return source
    if kind == "symlink":
        destination.symlink_to(source)
    elif kind == "hardlink":
        destination.hardlink_to(source)
    else:
        directory = destination.parent / "linked-directory"
        directory.symlink_to(source.parent, target_is_directory=True)
        return directory / source.name
    return destination


@pytest.mark.parametrize(("command", "flag"), OUTPUT_CASES)
@pytest.mark.parametrize("kind", ["direct", "symlink", "hardlink", "directory-symlink"])
@pytest.mark.parametrize("target", ["config", "policy"])
def test_artifacts_cannot_overwrite_inputs(
    tmp_path: Path, command: str, flag: str, kind: str, target: str
) -> None:
    config, policy, override = _inputs(tmp_path)
    snapshots = {path: path.read_bytes() for path in (config, policy, override)}
    source = config if target == "config" else policy
    collision = _alias(source, tmp_path / "alias", kind)
    outputs = {option: tmp_path / f"artifact-{index}" for index, option in enumerate(FLAGS[command])}
    outputs[flag] = collision
    safe_paths = [path for option, path in outputs.items() if option != flag]
    safe_paths[0].write_bytes(b"existing artifact")
    args = _args(command, config, policy, override)
    for option, path in outputs.items():
        args.extend([option, str(path)])

    result = CliRunner().invoke(main, args)

    assert result.exit_code == 2, result.output
    assert flag in result.stderr
    assert "aliases an input file" in result.stderr
    assert "no artifacts written" in result.stderr
    assert {path: path.read_bytes() for path in snapshots} == snapshots
    assert safe_paths[0].read_bytes() == b"existing artifact"
    assert not safe_paths[1].exists()


@pytest.mark.parametrize("kind", ["direct", "symlink", "hardlink"])
def test_watch_outputs_cannot_alias_selected_config(tmp_path: Path, kind: str) -> None:
    from mcp_audit.watcher import _validate_watch_outputs

    config, _, _ = _inputs(tmp_path)
    output = _alias(config, tmp_path / "watch-output", kind)
    with pytest.raises(click.BadParameter, match="aliases an input file"):
        _validate_watch_outputs(str(output), None, [config])


@pytest.mark.parametrize("flag", FLAGS["check"])
@pytest.mark.parametrize("kind", ["direct", "symlink", "hardlink"])
def test_scan_artifacts_cannot_overwrite_override(tmp_path: Path, flag: str, kind: str) -> None:
    config, policy, override = _inputs(tmp_path)
    before = override.read_bytes()
    output = _alias(override, tmp_path / "alias", kind)
    result = CliRunner().invoke(main, [*_args("check", config, policy, override), flag, str(output)])
    assert result.exit_code == 2, result.output
    assert flag in result.stderr
    assert "aliases an input file" in result.stderr
    assert override.read_bytes() == before


@pytest.mark.parametrize("flag", [*FLAGS["check"], "--card"])
@pytest.mark.parametrize("kind", ["direct", "symlink", "hardlink"])
def test_scan_artifacts_cannot_overwrite_selected_pin_baseline(tmp_path: Path, flag: str, kind: str) -> None:
    config, policy, override = _inputs(tmp_path)
    pin_file = tmp_path / "pins.yaml"
    pin_file.write_text("servers: {}\n", encoding="utf-8")
    before = pin_file.read_bytes()
    output = _alias(pin_file, tmp_path / "pin-alias", kind)
    other = tmp_path / "untouched-artifact"
    other_flag = "--sarif" if flag == "--output-json" else "--output-json"
    result = CliRunner().invoke(
        main,
        [
            *_args("check", config, policy, override),
            "--pin-file",
            str(pin_file),
            flag,
            str(output),
            other_flag,
            str(other),
        ],
    )

    assert result.exit_code == 2, result.output
    assert flag in result.stderr
    assert "aliases an input file" in result.stderr
    assert pin_file.read_bytes() == before
    assert not other.exists()


@pytest.mark.parametrize(("command", "flag"), OUTPUT_CASES)
@pytest.mark.parametrize("contents", ['{"mcpServers": {}}', '{"mcpServers":', '{"theme": "dark"}'])
@pytest.mark.parametrize("kind", ["direct", "symlink", "hardlink"])
def test_discovered_configs_without_servers_are_protected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    flag: str,
    contents: str,
    kind: str,
) -> None:
    config, policy, override = _inputs(tmp_path)
    discovered = tmp_path / "discovered.json"
    discovered.write_text(contents, encoding="utf-8")
    before = discovered.read_bytes()
    monkeypatch.setattr(CursorDiscoverer, "config_paths", lambda self: [discovered])
    output = _alias(discovered, tmp_path / "alias", kind)
    args = [
        command,
        "--config",
        str(config),
        "--policy",
        str(policy),
        "--skip-connect",
        "--override-config",
        str(override),
        "--include-discovered",
    ]
    other = tmp_path / "other-artifact"
    other_flag = next(option for option in FLAGS[command] if option != flag)
    result = CliRunner().invoke(main, [*args, other_flag, str(other), flag, str(output)])

    assert result.exit_code == 2, result.output
    assert flag in result.stderr
    assert "aliases an input file" in result.stderr
    assert discovered.read_bytes() == before
    assert not other.exists()


@pytest.mark.parametrize(("command", "first", "second"), PAIR_CASES)
@pytest.mark.parametrize("kind", ["direct", "symlink", "hardlink"])
def test_artifact_destinations_cannot_alias_each_other(
    tmp_path: Path, command: str, first: str, second: str, kind: str
) -> None:
    config, policy, override = _inputs(tmp_path)
    destination = tmp_path / "existing-artifact"
    destination.write_bytes(b"keep this artifact")
    alias = _alias(destination, tmp_path / "alias", kind)
    untouched = tmp_path / "untouched"
    third = next(flag for flag in FLAGS[command] if flag not in (first, second))
    result = CliRunner().invoke(
        main,
        [
            *_args(command, config, policy, override),
            first,
            str(destination),
            second,
            str(alias),
            third,
            str(untouched),
        ],
    )

    assert result.exit_code == 2, result.output
    assert first in result.stderr and second in result.stderr
    assert "aliases artifact destination" in result.stderr
    assert destination.read_bytes() == b"keep this artifact"
    assert alias.read_bytes() == b"keep this artifact"
    assert not untouched.exists()


@pytest.mark.parametrize("command", FLAGS)
def test_duplicate_new_artifact_destinations_are_rejected(tmp_path: Path, command: str) -> None:
    config, policy, override = _inputs(tmp_path)
    destination = tmp_path / "new-artifact"
    alias = tmp_path / "alias"
    alias.symlink_to(destination)
    first, second, _ = FLAGS[command]
    result = CliRunner().invoke(
        main, [*_args(command, config, policy, override), first, str(destination), second, str(alias)]
    )
    assert result.exit_code == 2, result.output
    assert first in result.stderr and second in result.stderr
    assert not destination.exists()


@pytest.mark.parametrize("command", FLAGS)
def test_distinct_artifacts_are_written_without_changing_inputs(tmp_path: Path, command: str) -> None:
    config, policy, override = _inputs(tmp_path)
    snapshots = {path: path.read_bytes() for path in (config, policy, override)}
    paths = [tmp_path / f"report.{extension}" for extension in ("json", "sarif", "html")]
    paths[0].write_text("old report", encoding="utf-8")
    args = _args(command, config, policy, override)
    for flag, path in zip(FLAGS[command], paths, strict=True):
        args.extend([flag, str(path)])
    result = CliRunner().invoke(main, args)

    assert result.exit_code == 0, result.output
    assert json.loads(paths[0].read_text())["servers_discovered"] == 5
    assert json.loads(paths[1].read_text())["version"] == "2.1.0"
    assert "<html" in paths[2].read_text()
    assert {path: path.read_bytes() for path in snapshots} == snapshots


def test_identity_errors_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = tmp_path / "artifact"

    def denied(path: Path, *args: object, **kwargs: object) -> Path:
        raise PermissionError("path inspection unavailable")

    monkeypatch.setattr(Path, "resolve", denied)
    with pytest.raises(click.BadParameter, match="Cannot verify output path") as error:
        validate_artifact_paths([("--html", output)], [])
    assert error.value.param_hint == "--html"
    with pytest.raises(click.BadParameter, match="Cannot verify input paths"):
        validate_artifact_paths([("--html", output)], [tmp_path / "config"])


SETTINGS = [
    ".claude.json",
    ".cursor/mcp.json",
    ".codeium/windsurf/mcp_config.json",
    ".vscode/mcp.json",
    ".codex/config.toml",
    ".codex/work.config.toml",
    ".codex/auth.json",
    "project/.mcp.json",
    "project/.vscode/mcp.json",
    "project/.codex/config.toml",
    "project/.cursor/mcp.json",
    "elsewhere/.mcp.json",
    "elsewhere/.CLAUDE/other.json",
    "etc/codex/requirements.toml",
]


@pytest.fixture
def real_places(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The clients' own places again, in a made-up home with a project."""
    for client, original in CONFIG_PATHS.items():
        monkeypatch.setattr(client, "config_paths", original)
    home = tmp_path / "home"
    monkeypatch.setenv("USERPROFILE", str(home))  # the home folder on Windows
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    assert extensions_root().is_relative_to(home)
    (home / "project").mkdir()
    monkeypatch.chdir(home / "project")
    (home / "project" / "one.json").write_bytes(SANDBOX.read_bytes())
    return home


def _settings(home: Path, place: str) -> Path:
    path = home / place
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("made up, must stay", encoding="utf-8")
    return path


@pytest.mark.parametrize("kind", ["direct", "symlink", "hardlink"])
@pytest.mark.parametrize("place", SETTINGS)
def test_a_report_never_replaces_client_settings_the_run_does_not_read(
    real_places: Path, place: str, kind: str
) -> None:
    settings = _settings(real_places, place)
    output = _alias(settings, real_places / "project" / "report.json", kind)
    result = CliRunner().invoke(
        main,
        ["check", "--config", "one.json", "--config-only", "--skip-connect", "--output-json", str(output)],
    )
    assert result.exit_code == 2, result.output
    reason = "several names" if kind == "hardlink" else "named like a settings file"
    assert reason in " ".join(result.output.split())
    assert settings.read_text(encoding="utf-8") == "made up, must stay"


@pytest.mark.parametrize("command", ["inspect", "check"])
def test_the_settings_of_another_project_are_kept(real_places: Path, command: str) -> None:
    settings = _settings(real_places, "selected/.mcp.json")
    args = [
        command,
        "--project",
        str(settings.parent),
        "--config",
        "one.json",
        "--output-json",
        str(settings),
    ]
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 2, result.output
    assert settings.read_text(encoding="utf-8") == "made up, must stay"


@pytest.mark.parametrize("linked", ["file", "folder"])
def test_settings_that_are_a_link_to_another_place_are_kept(real_places: Path, linked: str) -> None:
    theirs = _settings(real_places, "dotfiles/card.json")
    folder = extensions_root().parent / "Claude Extensions Settings"
    folder.parent.mkdir(parents=True)
    if linked == "folder":
        folder.symlink_to(theirs.parent)
    else:
        folder.mkdir()
        (folder / "card.json").symlink_to(theirs)
    with pytest.raises(click.BadParameter, match="named like a settings file"):
        validate_artifact_paths([("--html", folder / "card.json")], [])
    with pytest.raises(click.BadParameter, match="named like a settings file|is a link"):
        _outputs([folder], None)


WAYS = {
    "a link to a hard link": "report",
    "a link through a settings name": "report",
    "a folder made later": "new/../settings.json",
    "a folder made later, then a link": "new/../report",
    "a linked folder with a linked file": "alias/auth.json",
    "a folder linked through an extension": "reports/card.json",
}


@pytest.mark.parametrize("way", WAYS)
def test_settings_behind_a_detour_are_kept(real_places: Path, way: str) -> None:
    project, output = real_places / "project", real_places / "project" / WAYS[way]
    if way == "a folder made later":
        settings = _settings(real_places, "project/settings.json")
    elif way == "a link through a settings name":
        settings = _settings(real_places, "dotfiles/prefs")
        (real_places / ".claude.json").symlink_to("dotfiles/prefs")
        (project / "report").symlink_to(real_places / ".claude.json")
    elif way == "a linked folder with a linked file":
        settings = _settings(real_places, "store/user")
        (real_places / ".codex").mkdir()
        (real_places / ".codex/auth.json").symlink_to("../store/user")
        (project / "alias").symlink_to("../.codex")
    elif way == "a folder linked through an extension":
        settings = _settings(real_places, "store/card.json")
        (real_places / "Claude Extensions Settings").symlink_to("store")
        (project / "reports").symlink_to(real_places / "Claude Extensions Settings")
    else:
        settings = _settings(real_places, ".cursor/mcp.json")
        (project / "second").hardlink_to(settings)
        (project / "report").symlink_to("second")
    reason = "several names|named like a settings file"
    for as_json, as_sarif in ((str(output), None), (None, str(output))):
        with pytest.raises(click.BadParameter, match=reason):
            _validate_watch_outputs(as_json, as_sarif, [])
    args = ["check", "--config", "one.json", "--config-only", "--skip-connect", "--html", str(output)]
    assert CliRunner().invoke(main, args).exit_code == 2
    assert settings.read_text(encoding="utf-8") == "made up, must stay"


@pytest.mark.parametrize("pinned", [False, True])
def test_trust_replaces_a_link_and_leaves_what_it_led_to(real_places: Path, pinned: bool) -> None:
    theirs, pin, out = _settings(real_places, "theirs"), real_places / "pin", real_places / "out"
    (real_places / "second").hardlink_to(theirs)
    pin.write_text("{}", encoding="utf-8")
    out.mkdir()
    (out / "card.json").symlink_to(theirs)
    assert _outputs([out], pin if pinned else None)[0] == out / "card.json"


def test_a_file_that_goes_away_during_the_look_is_no_crash(
    real_places: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _settings(real_places, "report")
    real = Path.stat

    def gone(self: Path, **how: bool) -> os.stat_result:
        if self == report:
            raise FileNotFoundError
        return real(self, **how)

    monkeypatch.setattr(Path, "stat", gone)
    refuse_hard_links([("--html", report)])


def test_a_loop_of_links_is_refused(real_places: Path) -> None:
    for one, other in (("a", "b"), ("b", "a")):
        (real_places / one).symlink_to(other)
    with pytest.raises(click.BadParameter, match="Cannot verify output path"):
        validate_artifact_paths([("--html", real_places / "a")], [])


@pytest.mark.parametrize("pinned", [False, True])
def test_trust_keeps_the_settings_of_an_extension(real_places: Path, pinned: bool) -> None:
    settings = _settings(extensions_root().parent / "Claude Extensions Settings", "card.json")
    pin = real_places / "old-pin.json"
    pin.write_text("{}", encoding="utf-8")
    with pytest.raises(click.BadParameter, match="named like a settings file"):
        _outputs([settings.parent], pin if pinned else None)


def test_a_report_in_a_worktree_of_claude_code_is_replaced(real_places: Path) -> None:
    report = _settings(real_places, "project/.claude/worktrees/one/report.json")
    validate_artifact_paths([("--output-json", report)], [])


def test_the_folder_of_claude_desktop_is_kept_too(real_places: Path) -> None:
    folder = extensions_root().parent
    for name in (
        "claude_desktop_config.json",
        "Claude Extensions/a/manifest.json",
        "Claude Extensions Settings/a.json",
    ):
        settings = _settings(folder, name)
        with pytest.raises(click.BadParameter, match="named like a settings file"):
            validate_artifact_paths([("--html", settings)], [])


@pytest.mark.parametrize("command", ["inspect", "check"])
def test_an_older_report_is_still_replaced(real_places: Path, command: str) -> None:
    report = real_places / "project" / "report.json"
    report.write_text("older report", encoding="utf-8")
    args = [command, "--config", "one.json", "--output-json", str(report)]
    result = CliRunner().invoke(main, args)
    assert result.exit_code in (0, 1), result.output
    assert json.loads(report.read_text(encoding="utf-8"))


def test_only_the_output_itself_is_looked_at(real_places: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Trust promises not to look for client configuration, and a closed folder must not stop a report."""
    out = real_places / "out"
    out.mkdir()
    for name in ("card.json", "card.html", "pin.json"):
        (out / name).write_text("older", encoding="utf-8")

    def forbidden(*_: object) -> None:
        raise AssertionError("looked around")

    for client in _DISCOVERERS.values():
        monkeypatch.setattr(client, "config_paths", forbidden)
    monkeypatch.setattr("os.listdir", forbidden)
    monkeypatch.setattr("os.scandir", forbidden)
    _outputs([out], None)
    _outputs([out], out / "pin.json")
    validate_artifact_paths([("--sarif", out / "card.json")], [])


def test_watch_refuses_a_settings_name_before_the_file_exists(tmp_path: Path) -> None:
    from mcp_audit.watcher import _validate_watch_outputs

    new = tmp_path / ".vscode" / "audit.json"
    new.parent.mkdir()
    for as_json, as_sarif in ((str(new), None), (None, str(new))):
        with pytest.raises(click.BadParameter, match="written again and again"):
            _validate_watch_outputs(as_json, as_sarif, [])
    _validate_watch_outputs(str(tmp_path / "audit.json"), None, [])


@pytest.mark.parametrize(
    "place",
    [
        "Library/Application Support/Claude/config.json",
        "Library/Application Support/Claude/developer_settings.json",
        "project/team.code-workspace",
        "etc/managed-settings.json",
        "etc/managed-mcp.json",
        "a target behind a settings link",
    ],
)
def test_more_settings_are_kept(real_places: Path, monkeypatch: pytest.MonkeyPatch, place: str) -> None:
    monkeypatch.setattr("platform.system", lambda: "Darwin")
    if place.startswith("a target"):
        settings = _settings(real_places, "dotfiles/claude-settings")
        (real_places / ".claude").mkdir()
        (real_places / ".claude/settings.json").symlink_to(settings)
    else:
        settings = _settings(real_places, place)
    args = ["check", "--config", "one.json", "--config-only", "--skip-connect", "--sarif", str(settings)]
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 2, result.output
    assert settings.read_text(encoding="utf-8") == "made up, must stay"


def test_skills_scan_does_not_replace_client_settings(real_places: Path) -> None:
    settings = _settings(real_places, ".claude.json")
    skill = real_places / "project" / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: made-up\ndescription: made up\n---\nHello.\n")
    args = ["skills", "scan", str(skill), "--json-out", str(settings)]
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 1 and "settings file" in " ".join(result.output.split()), result.output
    assert settings.read_text(encoding="utf-8") == "made up, must stay"


@pytest.mark.parametrize("way", ["a detour through a folder made later", "a second name for the target"])
def test_watch_keeps_a_renamed_target_of_a_settings_link(real_places: Path, way: str) -> None:
    from mcp_audit.watcher import _validate_watch_outputs

    target = _settings(real_places, "dotfiles/kept-file")
    (real_places / ".claude").mkdir()
    (real_places / ".claude/settings.json").symlink_to(target)
    output = real_places / "dotfiles" / "kept-file"
    if way.startswith("a detour"):
        output = real_places / "dotfiles" / "nx" / ".." / "kept-file"
    else:
        (real_places / "dotfiles/second").hardlink_to(target)
    for as_json, as_sarif in ((str(output), None), (None, str(output))):
        with pytest.raises(click.BadParameter, match="settings file"):
            _validate_watch_outputs(as_json, as_sarif, [])


@pytest.mark.parametrize(
    "place",
    [
        ".codex/auth.json",
        ".cursor/cli-config.json",
        "Library/Application Support/Code/User/mcp.json",
        "Library/Application Support/Cursor/User/settings.json",
        "project/.vscode/settings.json",
        "claude-config/settings.json",
        "claude-config/settings.local.json",
        "claude-config/.claude.json",
    ],
)
def test_a_renamed_target_behind_these_settings_places_is_kept(
    real_places: Path, monkeypatch: pytest.MonkeyPatch, place: str
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Darwin")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(real_places / "claude-config"))
    target = _settings(real_places, "dotfiles/kept-file")
    (real_places / place).parent.mkdir(parents=True, exist_ok=True)
    (real_places / place).symlink_to(target)
    args = ["check", "--config", "one.json", "--config-only", "--skip-connect", "--sarif", str(target)]
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 2, result.output
    assert target.read_text(encoding="utf-8") == "made up, must stay"
