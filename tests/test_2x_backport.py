"""The 4.2.1 security repairs, tried on the 2.x line. All values are made up."""

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import click
import pytest
from click.testing import CliRunner, Result

from mcp_audit.artifact_paths import validate_artifact_paths
from mcp_audit.cli import main
from mcp_audit.discovery import _DISCOVERERS
from mcp_audit.discovery.claude_desktop import _config_paths_for_platform
from mcp_audit.pkgverify import PackageVerifier, resolve_package_refs, runner_source
from mcp_audit.redaction import redact_text
from tests.conftest import make_server_config

CONFIG_PATHS = {client: client.config_paths for client in _DISCOVERERS.values()}
SANDBOX = Path(__file__).resolve().parents[1] / "examples/sandbox/fixtures/synthetic-mcp-config.json"
KEPT = "made up, must stay"
WORD = "made-up-value"
KEY = "Zq7" + "madeUp9Kx2pLm4Rt8"
STATIC = ["--config", "one.json", "--config-only", "--skip-connect"]
WRITERS = {
    "check --output-json": ["check", *STATIC, "--output-json"],
    "check --sarif": ["check", *STATIC, "--sarif"],
    "check --html": ["check", *STATIC, "--html"],
    "check --card": ["check", *STATIC, "--card"],
    "inspect --output-json": ["inspect", "--config", "one.json", "--output-json"],
    "scan --json": ["scan", *STATIC, "--json"],
    "scan --sarif": ["scan", *STATIC, "--sarif"],
    "scan --html": ["scan", *STATIC, "--html"],
    "scan --card": ["scan", *STATIC, "--card"],
    "skills scan --json-out": ["skills", "scan", "skill", "--json-out"],
}
SETTINGS = [
    ".claude.json",
    ".cursor/mcp.json",
    ".codeium/windsurf/mcp_config.json",
    ".vscode/mcp.json",
    ".codex/config.toml",
    ".codex/auth.json",
    "project/.mcp.json",
    "project/.vscode/mcp.json",
    "elsewhere/.mcp.json",
    "elsewhere/.CLAUDE/other.json",
    "elsewhere/team.code-workspace",
    "elsewhere/managed-settings.json",
    "Claude Extensions Settings/made-up.json",
]


@pytest.fixture(autouse=True)
def made_up_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The clients' own places, in a made-up home with a project that reads one other file."""
    for client, original in CONFIG_PATHS.items():
        monkeypatch.setattr(client, "config_paths", original)
    home = tmp_path / "home"
    (home / "project" / "skill").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.chdir(home / "project")
    (home / "project" / "one.json").write_bytes(SANDBOX.read_bytes())
    (home / "project" / "skill" / "SKILL.md").write_text("---\nname: made-up\ndescription: x\n---\nHi.\n")
    return home


def _settings(home: Path, place: str) -> Path:
    path = home / place
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(KEPT, encoding="utf-8")
    return path


def _refused(args: list[str], settings: Path) -> None:
    result = CliRunner().invoke(main, args)
    assert result.exit_code in (1, 2), result.output
    said = " ".join(result.output.split())
    assert "settings file" in said or "several names" in said, said
    assert settings.read_text(encoding="utf-8") == KEPT


@pytest.mark.parametrize("writer", WRITERS)
def test_no_report_replaces_settings_the_run_did_not_read(made_up_home: Path, writer: str) -> None:
    settings = _settings(made_up_home, ".claude.json")
    _refused([*WRITERS[writer], str(settings)], settings)


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
@pytest.mark.parametrize("writer", WRITERS)
def test_no_other_name_of_settings_is_written(made_up_home: Path, writer: str, kind: str) -> None:
    settings = _settings(made_up_home, ".cursor/mcp.json")
    output = made_up_home / "project" / "report"
    if kind == "symlink":
        output.symlink_to(settings)
    else:
        output.hardlink_to(settings)
    result = CliRunner().invoke(main, [*WRITERS[writer], str(output)])
    assert result.exit_code in (1, 2), result.output
    assert settings.read_text(encoding="utf-8") == KEPT


@pytest.mark.parametrize("place", SETTINGS)
def test_every_settings_place_is_kept(made_up_home: Path, place: str) -> None:
    settings = _settings(made_up_home, place)
    _refused([*WRITERS["check --output-json"], str(settings)], settings)


def test_claude_desktop_settings_are_kept(made_up_home: Path) -> None:
    for place in _config_paths_for_platform():
        for name in (place.name, "config.json", "developer_settings.json"):
            settings = _settings(made_up_home, str(place.with_name(name).relative_to(made_up_home)))
            with pytest.raises(click.BadParameter, match="settings file"):
                validate_artifact_paths([("--html", settings)], [])


def test_the_target_of_a_settings_link_is_kept(made_up_home: Path) -> None:
    target = _settings(made_up_home, "dotfiles/kept-file")
    (made_up_home / ".claude").mkdir()
    (made_up_home / ".claude/settings.json").symlink_to(target)
    _refused([*WRITERS["check --sarif"], str(target)], target)


def test_a_loop_of_links_is_refused(made_up_home: Path) -> None:
    for one, other in (("a", "b"), ("b", "a")):
        (made_up_home / one).symlink_to(other)
    with pytest.raises(click.BadParameter, match="Cannot verify output path"):
        validate_artifact_paths([("--html", made_up_home / "a")], [])


@pytest.mark.parametrize("writer", WRITERS)
def test_an_older_report_is_still_replaced(made_up_home: Path, writer: str) -> None:
    report = made_up_home / "project" / "report.out"
    report.write_text("older report", encoding="utf-8")
    result = CliRunner().invoke(main, [*WRITERS[writer], str(report)])
    assert report.read_text(encoding="utf-8") != "older report", result.output


@pytest.mark.parametrize("flag", ["--json", "--sarif"])
@pytest.mark.parametrize("place", [".claude.json", "project/.vscode/audit.json"])
def test_watch_writes_over_no_settings(
    made_up_home: Path, monkeypatch: pytest.MonkeyPatch, flag: str, place: str
) -> None:
    settings = _settings(made_up_home, place)
    watched = made_up_home / "project" / "one.json"
    monkeypatch.setattr("mcp_audit.watcher._get_watch_paths", lambda: [watched])
    # The optional extra is not needed: the refusal comes before anything is watched.
    monkeypatch.setitem(sys.modules, "watchfiles", SimpleNamespace(awatch=None))
    _refused(["watch", "--skip-connect", flag, str(settings)], settings)


@pytest.mark.parametrize(
    "flag", ["--api-key=", "--token=", "-password=", "--registry=", "--index-url=", "--from=", "--cache="]
)
@pytest.mark.parametrize("command", ["npx", "uvx", "pipx", "npm", "uv"])
def test_a_value_after_an_empty_option_is_no_package(command: str, flag: str) -> None:
    lead = {"pipx": ["run"], "npm": ["exec"], "uv": ["tool", "run"]}.get(command, [])
    args = [*lead, flag, WORD, "pkg@1.2.3"]
    config = make_server_config(command=command, args=args)
    if command in ("npx", "uvx"):  # 2.x asks for the source of these only
        assert runner_source(command, args) == (None, True)
    assert resolve_package_refs(config) == []
    asked: list[object] = []
    PackageVerifier(fetch=lambda ref: asked.append(ref)).capture(config)
    assert asked == []


def test_a_value_after_an_empty_docker_option_is_no_image() -> None:
    assert runner_source("docker", ["run", "--env=", f"K={WORD}", "img"]) == (None, True)


def test_an_option_with_its_value_is_read_as_before() -> None:
    config = make_server_config(command="npx", args=["--registry=https://host.invalid", "pkg@1.2.3"])
    assert [(r.name, r.version) for r in resolve_package_refs(config)] == [("pkg", "1.2.3")]


@pytest.mark.parametrize(
    "command",
    [
        f"https://host.invalid/mcp?token={KEY}",
        f"https://u:{KEY}@host.invalid/mcp",
        f"npx -y pkg --token {KEY}",
        f"API_KEY={KEY} npx pkg",
    ],
)
def test_discover_shows_no_secret_of_a_start_command(made_up_home: Path, command: str) -> None:
    (made_up_home / ".claude.json").write_text(json.dumps({"mcpServers": {"a": {"command": command}}}))
    for extra in ([], ["--verbose"]):
        table = CliRunner().invoke(main, ["discover", *extra], env={"COLUMNS": "250"})
        assert table.exit_code == 0 and "(1 total)" in table.output, table.output
        assert not any(KEY[i : i + 6] in table.output for i in range(len(KEY) - 5))


@pytest.mark.parametrize(
    "halves",
    [
        ("ghs_123456_eyJ", "madeUp.madeUpPayload01.madeUpSignature01"),
        ("AIza", "MadeUp0123456789abcdefghijklmnopqrs"),
        ("AGE-SECRET-KEY-1", "MADEUPQPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN"),
        ("AGE-SECRET-KEY-PQ-1", "MADEUPQPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN"),
    ],
    ids=["github-app", "google", "age", "age-pq"],
)
def test_newer_key_shapes_are_hidden(halves: tuple[str, str]) -> None:
    secret = "".join(halves)
    shown = redact_text(f"the key is {secret} here")
    assert secret[-24:] not in shown and secret[:12] not in shown


def test_watch_writes_over_no_file_it_reads(made_up_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = made_up_home / "project"
    extra = _settings(made_up_home, "project/team-servers")
    monkeypatch.setattr("mcp_audit.watcher._get_watch_paths", lambda: [project / "one.json"])
    monkeypatch.setitem(sys.modules, "watchfiles", SimpleNamespace(awatch=None))
    for output in (project / "one.json", extra):
        before = output.read_bytes()
        args = ["watch", "--skip-connect", "--config", str(extra), "--json", str(output)]
        result = CliRunner().invoke(main, args)
        assert result.exit_code == 2 and "aliases" in result.output, result.output
        assert output.read_bytes() == before


def _watch(monkeypatch: pytest.MonkeyPatch, made_up_home: Path, *args: str) -> Result:
    watched = made_up_home / "project" / "one.json"
    monkeypatch.setattr("mcp_audit.watcher._get_watch_paths", lambda: [watched])
    # The optional extra is not needed: the refusal comes before anything is watched.
    monkeypatch.setitem(sys.modules, "watchfiles", SimpleNamespace(awatch=None))
    return CliRunner().invoke(main, ["watch", "--skip-connect", *args])


@pytest.mark.parametrize("flag", ["--json", "--sarif"])
@pytest.mark.parametrize("place", ["project/team.code-workspace", "elsewhere/.mcp.json"])
def test_watch_writes_into_no_hard_link_of_settings(
    made_up_home: Path, monkeypatch: pytest.MonkeyPatch, flag: str, place: str
) -> None:
    settings = _settings(made_up_home, place)
    output = made_up_home / "project" / "r.out"
    output.hardlink_to(settings)
    result = _watch(monkeypatch, made_up_home, flag, str(output))
    assert result.exit_code == 2 and "several names" in " ".join(result.output.split()), result.output
    assert settings.read_text(encoding="utf-8") == KEPT


@pytest.mark.parametrize("which", ["override", "pin"])
def test_watch_writes_over_neither_overrides_nor_pins(
    made_up_home: Path, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    if which == "override":
        kept = made_up_home / "project" / "ov.yaml"
        kept.write_text("{}\n", encoding="utf-8")
        extra = ["--override-config", str(kept)]
    else:
        kept = _settings(made_up_home, ".mcp-audit-pins.yaml")
        extra = []
        monkeypatch.setattr("mcp_audit.pinning.DEFAULT_PIN_PATH", kept)
    before = kept.read_bytes()
    result = _watch(monkeypatch, made_up_home, *extra, "--json", str(kept))
    assert result.exit_code == 2 and "aliases" in result.output, result.output
    assert kept.read_bytes() == before


@pytest.mark.parametrize(
    ("command", "args", "row"),
    [
        ("uvx", ["--python=", "made-up-server"], "not checked"),
        ("uvx", ["--index-url=", "made-up-server"], "not checked"),
        ("pipx", ["run", "--index-url=", "made-up-server"], "not checked"),
        ("npm", ["exec", "--registry=", "made-up-server"], "not checked"),
        ("npx", ["made-up-server@1.2.3"], ">0</span>"),
    ],
)
def test_the_card_does_not_call_an_unread_launch_checked(
    made_up_home: Path, command: str, args: list[str], row: str
) -> None:
    project = made_up_home / "project"
    server = {"command": command, "args": args}
    (project / "one.json").write_text(json.dumps({"mcpServers": {"a": server}}))
    result = CliRunner().invoke(main, ["check", *STATIC, "--card", "card.html"])
    assert result.exit_code in (0, 1), result.output
    card = (project / "card.html").read_text(encoding="utf-8")
    line = card[card.index("Auto-updating launches") :][:160]
    assert row in line.lower(), line
