"""The package or image of a start command is named only where the arguments leave no doubt."""

import asyncio
import json
import urllib.request
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit.cli import main
from mcp_audit.pkgverify import (
    ArtifactVerifier,
    PackageVerifier,
    launch_read_fully,
    resolve_package_refs,
    runner_source,
)
from mcp_audit.server import _build_mcp_server
from tests.conftest import make_server_config

VALUE = "made-up-value@1.2.3"
UNKNOWN = ["--token", "--unknown", "-k", "-xk", "-password", "-pat", "-client-secret", "-webhook"]
NPM_SWITCHES = ["-yes", "--yes", "-y", "--y", "-yq", "-quiet", "-dd", "-ws", "-no-color", "--no", "-force"]


@pytest.mark.parametrize(
    "command,args,source",
    [
        *(("npx", ["-y", flag, VALUE, "pkg"], None) for flag in [*UNKNOWN, "--pack", "-cal", "--ye", "-n"]),
        *(("npx", ["--registry", flag, VALUE, "pkg"], None) for flag in UNKNOWN),
        *(("uvx", [flag, VALUE, "pkg"], None) for flag in UNKNOWN),
        *(("docker", ["run", "-it", flag, VALUE, "img"], None) for flag in UNKNOWN),
        *(("npx", [flag, "pkg@1.2.3"], "pkg@1.2.3") for flag in NPM_SWITCHES),
        *(("npx", [flag, "pkg", "cmd"], "pkg") for flag in ("-package", "--package", "-p", "--p")),
        *(("npx", [flag, VALUE, "pkg"], "pkg") for flag in ("-call", "-c", "-registry", "--w")),
        *(("uvx", [*flag.split(), "pkg"], "pkg") for flag in ("-qn", "-p3.13", "-p 3.13", "--with")),
        *(
            ("docker", ["run", flag, "img"], "img")
            for flag in ("-it", "-ti", "-eVALUE", "-p8080:80", "--env=A=b")
        ),
        ("docker", ["--context", "x", "container", "run", "-e", "A=b", "image", "-t", VALUE], "image"),
        ("npx", ["-y", "pkg", "--token", VALUE], "pkg"),
    ],
)
def test_the_source_is_named_only_without_doubt(command: str, args: list[str], source: str | None) -> None:
    assert runner_source(command, args) == (source, source is None)
    refs = resolve_package_refs(make_server_config(command=command, args=args))
    assert [ref.name for ref in refs] == ([] if command == "docker" or source is None else ["pkg"])


@pytest.mark.parametrize("redact", [[], ["--redact"]])
@pytest.mark.parametrize("command,start", [("npx", []), ("uvx", []), ("docker", ["run"])])
def test_outputs_name_no_doubtful_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, start: list[str], redact: list[str]
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    asked: list[str] = []

    def offline(request: urllib.request.Request, **_: object) -> None:
        asked.append(request.full_url)
        raise OSError("offline")

    monkeypatch.setattr("urllib.request.urlopen", offline)
    login = "https://me:made-up-value@example.test/mcp"
    value = VALUE if command == "npx" else "made-up-value==1.2.3"
    starts = {flag: [*start, flag, value, "pkg"] for flag in ("--token", "--api-key", "-password")}
    for name, args in [*((command, args) for args in starts.values()), ("npx", [f"git+{login}"])]:
        config = make_server_config(command=name, args=args)
        assert PackageVerifier().capture(config) == ArtifactVerifier().capture(config).hashes == {}
    servers = {name: {"command": command, "args": args} for name, args in starts.items()}
    entries = {**servers, "url": {"url": login}}
    (tmp_path / ".claude.json").write_text(json.dumps({"mcpServers": entries}))
    files = [f"--{kind}={kind}" for kind in ("output-json", "html", "sarif", "card")]
    options = ["--include-discovered", "--details", "--sarif-profile", "extended", *files, *redact]
    result = CliRunner().invoke(main, ["check", *options])
    table = CliRunner().invoke(main, ["discover", "--verbose"], env={"COLUMNS": "200"})
    assert result.exit_code == table.exit_code == 0, result.output
    assert "--api-key" in table.output and "example.test" in table.output
    static = {"skip_connect": True}
    answer = asyncio.run(_build_mcp_server().call_tool("scan_mcp_servers", static)).content[0].text
    shown = [
        result.output,
        table.output,
        answer,
        *asked,
        *((tmp_path / f[2:].split("=")[0]).read_text() for f in files),
    ]
    assert not any("made-up-value" in text for text in shown)
    findings = json.loads((tmp_path / "output-json").read_text())["config_health_findings"]
    assert [finding["finding_type"] for finding in findings].count("package_runner_source_review") == 3


@pytest.mark.parametrize(
    "args",
    [
        ["run", "--unknown", "v", "img"],
        ["run", "--name=", "img"],
        ["container", "run", "--env=", "K=v", "img"],
    ],
)
def test_a_docker_start_command_that_was_not_read_is_not_called_checked(args: list[str]) -> None:
    assert not launch_read_fully(make_server_config(command="docker", args=args))


@pytest.mark.parametrize(
    "args",
    [
        ["run", "-i", "--rm", "img"],
        ["run", "-i", "--rm", "-e", "KEY", "img"],
        ["run", "--name", "made-up", "img"],
        ["run", "-v", "/made/up:/data", "img"],
        ["run", "-p", "8080:80", "img"],
        ["run", "--network", "host", "img"],
        ["container", "run", "-i", "img"],
        ["compose", "up"],
    ],
)
def test_an_ordinary_docker_start_command_stays_checked(args: list[str]) -> None:
    assert launch_read_fully(make_server_config(command="docker", args=args))


@pytest.mark.parametrize("args", [["--lfs", "pkg==1.0.0"], ["--lfs", "--quiet", "pkg==1.0.0"]])
def test_the_uv_switch_lfs_takes_no_value(args: list[str]) -> None:
    config = make_server_config(command="uvx", args=args)
    assert runner_source("uvx", args) == ("pkg==1.0.0", False)
    assert launch_read_fully(config)
    assert [(ref.name, ref.version) for ref in resolve_package_refs(config)] == [("pkg", "1.0.0")]
