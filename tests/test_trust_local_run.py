"""local:PATH in a run: a copy goes into the container, never a mount. With a stand-in for the client."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit.trust import cli as trust_cli
from mcp_audit.trust.cli import trust
from mcp_audit.trust.local import tree_digest
from mcp_audit.trust.models import Observation
from mcp_audit.trust.resolve import Resolver, TargetError, parse_target, target_key
from mcp_audit.trust.run import TrustResult
from mcp_audit.trust.sandbox import Sandbox, SandboxConfig, SandboxError
from mcp_audit.trust.verdict import build_card
from tests.test_trust_local import SENTINEL, make_project, names
from tests.test_trust_proxy_isolation import CLIENT, SECRET


class Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.cp_input = b""
        self.cp_inputs: list[bytes] = []

    async def __call__(self, *args: str, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        self.calls.append(args)
        if args[0] == "cp":
            self.cp_input = kwargs["input"]  # type: ignore[assignment]
            self.cp_inputs.append(self.cp_input)
        return subprocess.CompletedProcess(list(args), 0, b"a" * 64 if args[0] == "commit" else b"", b"")


async def test_prepare_local_copies_a_tar_and_never_mounts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/local/bin/docker")
    project = make_project(tmp_path)
    before = tree_digest(project)
    resolution = Resolver(lambda url: {}).resolve(f"local:{project}")
    assert resolution.input == "local:demo" and str(tmp_path) not in resolution.model_dump_json()
    sandbox = Sandbox(SandboxConfig())
    recorder = Recorder()
    monkeypatch.setattr(sandbox, "docker", recorder)
    assert resolution.package is not None
    prepared = await sandbox.prepare(resolution.package)
    verbs = [c[0] for c in recorder.calls]
    assert verbs[:4] == ["create", "cp", "start", "cp"] and "commit" in verbs
    flat = [arg for call in recorder.calls for arg in call]
    assert not {"-v", "--volume", "--mount", "--privileged"} & set(flat)
    assert "--only-binary=:all:" in flat and SENTINEL.encode() not in recorder.cp_input
    # the first copy (before the install runs) holds only the dependency list
    assert names(recorder.cp_inputs[0]) == ["srv", "srv/requirements.txt"]
    assert prepared.version == "0.2.0" and prepared.command[0] == "/srv/venv/bin/python"
    assert tree_digest(project) == before


async def test_prepare_local_refuses_before_any_container_work(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/local/bin/docker")
    project = make_project(tmp_path)
    resolution = Resolver(lambda url: {}).resolve(f"local:{project}")
    (project / "escape").symlink_to("/etc/hosts")
    sandbox = Sandbox(SandboxConfig())
    recorder = Recorder()
    monkeypatch.setattr(sandbox, "docker", recorder)
    assert resolution.package is not None
    with pytest.raises(SandboxError, match="leaves the folder"):
        await sandbox.prepare(resolution.package)
    assert recorder.calls == []


def test_parse_target_and_cli_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert parse_target("local:./x").kind == "local"
    with pytest.raises(TargetError):
        parse_target("local:  ")
    monkeypatch.chdir(tmp_path)
    keys = {target_key(parse_target(f"local:{path}")) for path in ("demo", "./demo/", str(tmp_path / "demo"))}
    assert len(keys) == 1 and keys.pop().startswith("demo-")
    result = CliRunner().invoke(trust, [f"local:{tmp_path / 'missing'}"])
    assert result.exit_code == 3 and "does not exist" in result.output and str(tmp_path) not in result.output


def test_output_folder_inside_the_project_is_refused(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    result = CliRunner().invoke(trust, [f"local:{project}", "--out", str(project / "cards")])
    assert result.exit_code == 3 and "inside the project folder" in result.output
    assert not (project / "cards").exists()


async def test_client_proxies_do_not_reach_the_local_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = tmp_path / "docker"
    client.write_text(CLIENT)
    client.chmod(0o755)
    address = f"http://user:{SECRET}@proxy.example.test:3128"
    (tmp_path / "config.json").write_text(
        json.dumps({"proxies": {"default": {"httpProxy": address, "noProxy": address}}})
    )
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path))
    monkeypatch.setenv("HTTPS_PROXY", address)
    package = Resolver(lambda url: {}).resolve(f"local:{make_project(tmp_path)}").package
    assert package is not None
    async with Sandbox(SandboxConfig(binary=str(client))) as sandbox:
        await sandbox.prepare(package)
    (create,) = [json.loads(line) for line in (tmp_path / "calls.jsonl").read_text().splitlines()]
    proxies = [value for key, value in create["env"].items() if key.lower().endswith("_proxy")]
    assert create["verb"] == "create" and proxies == [""] * 10 and SECRET not in json.dumps(create)


async def test_a_failed_dependency_install_shows_no_credential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = tmp_path / "docker"
    client.write_text(
        f"#!{sys.executable}\nimport sys\n"
        "if sys.argv[1] == 'version': print('1 linux/any')\n"
        "elif sys.argv[1] == 'cp': sys.stdin.buffer.read()\n"
        "elif sys.argv[1] == 'start':\n"
        f"    sys.exit('index http://user:{SECRET}@index.example.test refused, see {tmp_path}/pip.log')\n"
    )
    client.chmod(0o755)
    monkeypatch.setenv("HOME", str(tmp_path))
    package = Resolver(lambda url: {}).resolve(f"local:{make_project(tmp_path)}").package
    assert package is not None
    with pytest.raises(SandboxError, match="Dependency install failed") as caught:
        async with Sandbox(SandboxConfig(binary=str(client))) as sandbox:
            await sandbox.prepare(package)
    text = str(caught.value)
    assert SECRET not in text and "exit code 1" in text and str(tmp_path) not in text


def test_card_of_a_local_folder_suggests_no_launch_entry(tmp_path: Path) -> None:
    resolution = Resolver(lambda url: {}).resolve(f"local:{make_project(tmp_path)}")
    card = build_card(resolution, Observation(mode="container", status="complete"), [], None)
    assert "published metadata" not in card.model_dump_json() and "mcpServers" not in card.model_dump_json()


def test_folder_change_is_noticed_for_a_target_with_spaces(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    project = make_project(tmp_path)

    async def run(target: str, resolver: Resolver, options: object) -> TrustResult:
        (project / "new.txt").write_text("written during the run")
        observation = Observation(mode="container", status="complete")
        return TrustResult(build_card(resolver.resolve(target), observation, [], None), None)

    monkeypatch.setattr(trust_cli, "run_trust", run)
    out = tmp_path / "out"
    result = CliRunner().invoke(trust, [f" local:{project}", "--out", str(out)])
    assert result.exit_code == 3 and "changed during the check" in result.output
    assert not out.exists()


@pytest.mark.parametrize("failing", ["create", "start", "cp", "commit"])
async def test_a_local_run_that_fails_removes_what_it_made(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failing: str
) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/local/bin/docker")
    calls: list[tuple[str, ...]] = []

    async def run(self: Sandbox, *args: str, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(args)
        if args[0] == failing:
            if kwargs.get("check", True):
                raise SandboxError(f"docker {failing} failed.")
            return subprocess.CompletedProcess(list(args), 1, b"", b"")
        return subprocess.CompletedProcess(
            list(args), 0, b"1 linux/any" if args[0] == "version" else b"", b""
        )

    monkeypatch.setattr(Sandbox, "docker", run)
    package = Resolver(lambda url: {}).resolve(f"local:{make_project(tmp_path)}").package
    assert package is not None
    with pytest.raises(SandboxError):
        async with Sandbox(SandboxConfig()) as sandbox:
            await sandbox.prepare(package)
    # The clean-up finds everything of this run by its label.
    (create,) = [call for call in calls if call[0] == "create"]
    assert sandbox.label in create
    for listing in ("ps", "images"):
        assert any(call[0] == listing and f"label={sandbox.label}" in call for call in calls)


def test_project_text_is_cleaned_before_it_reaches_a_card(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    file = project / "pyproject.toml"
    private = f'description = "see http://user:{SECRET}@docs.example.test/x"'
    file.write_text(file.read_text().replace('description = "demo"', private))
    resolution = Resolver(lambda url: {}).resolve(f"local:{project}")
    text = build_card(resolution, Observation(mode="none", status="skipped"), [], None).model_dump_json()
    assert SECRET not in text and "docs.example.test" in text and str(tmp_path) not in text
