"""The package or image of a start command is named only where the arguments leave no doubt."""

import asyncio
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit.cli import main
from mcp_audit.pkgverify import resolve_package_refs, runner_source
from mcp_audit.server import _build_mcp_server
from tests.conftest import make_server_config

VALUE = "made-up-value@1.2.3"
UNKNOWN = ["--unknown", "--other-option", "-k", "-xk", "-password", "-pat", "-client-secret", "-webhook"]
# npm reads a word with one dash as one option, and these are switches.
NPM_SWITCHES = ["-yes", "--yes", "-y", "--y", "-yq", "-quiet", "-dd", "-ws", "-no-color", "--no", "-force"]


@pytest.mark.parametrize(
    "command,args,source",
    [
        *(("npx", [flag, VALUE, "-y", "pkg"], None) for flag in UNKNOWN),
        *(("npx", ["-y", flag, VALUE, "pkg"], None) for flag in UNKNOWN),
        *(("uvx", [flag, VALUE, "pkg"], None) for flag in UNKNOWN),
        *(("docker", ["run", "-it", flag, VALUE, "img"], None) for flag in UNKNOWN),
        ("docker", ["--unknown", VALUE, "run", "img"], None),
        *(("npx", ["-y", "--registry", flag, VALUE, "pkg"], None) for flag in UNKNOWN),
        *(("npx", [flag, VALUE, "pkg"], None) for flag in ("--pack", "--packag", "-cal", "--ye", "-n")),
        *(("npx", [flag, "pkg@1.2.3"], "pkg@1.2.3") for flag in NPM_SWITCHES),
        *(("npx", [flag, "pkg", "cmd"], "pkg") for flag in ("-package", "--package", "-p", "--p")),
        *(("npx", [flag, VALUE, "pkg"], "pkg") for flag in ("-call", "-c", "-registry", "--w")),
        ("npx", ["-package=pkg", "cmd"], "pkg"),
        *(("docker", ["run", flag, "img"], "img") for flag in ("-it", "-ti", "-itd", "-eVALUE", "-p8080:80")),
        *(("uvx", [flag, "pkg"], "pkg") for flag in ("-qn", "-p3.13", "-vv")),
        ("npx", ["-y", "pkg", "--token", VALUE], "pkg"),
        ("npx", ["--unknown=x", "--unknown", "-y", "--no-color", "pkg"], "pkg"),
        ("npx", ["--registry", "https://registry.example.test", "--package", "a@1.0.0", "cmd"], "a@1.0.0"),
        ("uvx", ["-p", "3.13", "--index-url", "https://index.example.test", "--from", "pkg", "cmd"], "pkg"),
        (
            "docker",
            ["--context", "x", "run", "-it", "--rm", "-p8080:80", "-u", "me", "-e", "A=b", "img"],
            "img",
        ),
        ("docker", ["container", "run", "--env-file", "f", "img:1", "-t", VALUE], "img:1"),
    ],
)
def test_the_source_is_named_only_without_doubt(command: str, args: list[str], source: str | None) -> None:
    assert runner_source(command, args) == (source, source is None)


@pytest.mark.parametrize("flag", UNKNOWN)
@pytest.mark.parametrize("command", ["npx", "npm exec", "uvx", "uv tool run", "uv run", "pipx run"])
def test_no_package_is_taken_from_the_word_after_an_unknown_option(command: str, flag: str) -> None:
    name, *start = command.split()
    for value in (VALUE, "made-up-value==1.2.3"):
        config = make_server_config(command=name, args=[*start, flag, value, "pkg"])
        assert resolve_package_refs(config) == []


@pytest.mark.parametrize("flag", NPM_SWITCHES)
@pytest.mark.parametrize("command,start", [("npx", []), ("npm", ["exec"])])
def test_package_checks_keep_the_package_after_a_switch(command: str, start: list[str], flag: str) -> None:
    config = make_server_config(command=command, args=[*start, flag, "pkg@1.2.3"])
    assert [ref.key() for ref in resolve_package_refs(config)] == ["npm:pkg:1.2.3"]


@pytest.mark.parametrize("flag", ["-call", "--call", "-c", "-registry"])
@pytest.mark.parametrize("command,start", [("npx", []), ("npm", ["exec"])])
def test_package_checks_pass_over_the_value_of_an_option(command: str, start: list[str], flag: str) -> None:
    config = make_server_config(command=command, args=[*start, flag, VALUE, "pkg@1.2.3"])
    assert [ref.key() for ref in resolve_package_refs(config)] == ["npm:pkg:1.2.3"]


@pytest.mark.parametrize("redact", [[], ["--redact"]])
@pytest.mark.parametrize("command,start", [("npx", []), ("uvx", []), ("docker", ["run"])])
def test_outputs_name_no_doubtful_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, start: list[str], redact: list[str]
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    servers = {
        name: {"command": command, "args": [*start, flag, VALUE, "pkg"]}
        for name, flag in (("a", "--token"), ("b", "--api-key"), ("d", "-password"))
    }
    servers["c"] = {"url": "https://example.test/mcp?token=made-up-value"}
    (tmp_path / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    files = [f"--{kind}={kind}" for kind in ("output-json", "html", "sarif", "card")]
    options = ["--include-discovered", "--details", "--sarif-profile", "extended", *files, *redact]
    result = CliRunner().invoke(main, ["check", *options])
    assert result.exit_code == 0, result.output
    answer = asyncio.run(_build_mcp_server().call_tool("scan_mcp_servers", {})).content[0].text
    report = (tmp_path / "output-json").read_text()
    table = CliRunner().invoke(main, ["discover", "--verbose"], env={"COLUMNS": "200"})
    assert table.exit_code == 0 and "--api-key" in table.output and "example.test" in table.output
    shown = [
        result.output,
        table.output,
        report,
        answer,
        *((tmp_path / kind).read_text() for kind in ("html", "sarif", "card")),
    ]
    assert not any("made-up-value" in text for text in shown)
    kinds = [finding["finding_type"] for finding in json.loads(report)["config_health_findings"]]
    assert kinds.count("package_runner_source_review") == 3
