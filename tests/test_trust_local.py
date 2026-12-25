"""local:PATH targets: filtered copy, never a mount, never a secret, folder unchanged."""

from __future__ import annotations

import io
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit.cli import main
from mcp_audit.trust.local import (
    LocalError,
    build_archive,
    read_project,
    resolve_folder,
    start_command,
    tree_digest,
)
from mcp_audit.trust.resolve import Resolver, TargetError, parse_target
from mcp_audit.trust.sandbox import Sandbox, SandboxConfig, SandboxError

SENTINEL = "FAKE-KEY-DO-NOT-COPY-7f3a"
PYPROJECT = """[project]
name = "demo-server"
version = "0.2.0"
description = "demo"
dependencies = ["fastmcp>=4,<5", "httpx"]

[project.scripts]
demo-server = "demo_server.app:main"
"""


def make_project(root: Path) -> Path:
    project = root / "demo"
    (project / "src/demo_server").mkdir(parents=True)
    (project / "pyproject.toml").write_text(PYPROJECT)
    (project / "src/demo_server/app.py").write_text("def main():\n    pass\n")
    (project / ".env").write_text(f"API_KEY={SENTINEL}\n")
    (project / "deploy.key").write_text(SENTINEL)
    (project / "id_ed25519").write_text(SENTINEL)
    (project / ".git").mkdir()
    (project / ".git/config").write_text(f"token={SENTINEL}")
    (project / ".venv/lib").mkdir(parents=True)
    (project / ".venv/lib/x.py").write_text(SENTINEL)
    (project / "credentials.json").write_text(SENTINEL)
    return project


def read_project_text(dep: str) -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as raw:
        (Path(raw) / "pyproject.toml").write_text(PYPROJECT.replace('"httpx"', f'"{dep}"'))
        read_project(Path(raw))


def names(tar_bytes: bytes) -> list[str]:
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as archive:
        return archive.getnames()


def test_archive_leaves_out_secrets_and_never_contains_them(tmp_path: Path) -> None:
    folder = resolve_folder(str(make_project(tmp_path)))
    archive = build_archive(folder, read_project(folder))
    listed = names(archive.tar)
    assert "srv/app/src/demo_server/app.py" in listed
    assert names(archive.requirements_tar) == ["srv", "srv/requirements.txt"]
    assert not any(
        part in name
        for name in listed
        for part in (".env", ".git", ".venv", "deploy.key", "id_ed25519", "credentials")
    )
    assert SENTINEL.encode() not in archive.tar and SENTINEL.encode() not in archive.requirements_tar
    assert {".env", "deploy.key", ".git/", ".venv/"} <= set(archive.skipped)


def test_more_secret_shapes_are_left_out_and_plain_modules_stay(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    for name in (".pgpass", "client_secret.json", "secrets_prod.yaml", "credentials-prod.json", "token.p8"):
        (project / name).write_text(SENTINEL)
    for sub in ("secrets", "credentials", ".venv-3.12", ".envs"):
        (project / sub).mkdir(exist_ok=True)
        (project / sub / "inner.txt").write_text(SENTINEL)
    (project / "oddenv").mkdir()
    (project / "oddenv/pyvenv.cfg").write_text("home = /x")
    (project / "oddenv/lib.py").write_text(SENTINEL)
    (project / "secrets.py").write_text("def get(): ...\n")
    folder = resolve_folder(str(project))
    archive = build_archive(folder, read_project(folder))
    assert SENTINEL.encode() not in archive.tar
    assert "srv/app/secrets.py" in names(archive.tar)
    assert any("oddenv" in item and "virtual environment" in item for item in archive.skipped)


def test_git_file_with_a_private_path_is_not_copied(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    shutil.rmtree(project / ".git")
    (project / ".git").write_text("gitdir: /Users/someone/private/repo/.git/worktrees/x")
    folder = resolve_folder(str(project))
    assert b"someone" not in build_archive(folder, read_project(folder)).tar


def test_unreadable_file_becomes_a_clear_error_without_a_path(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    locked = project / "locked.txt"
    locked.write_text("x")
    locked.chmod(0)
    try:
        folder = resolve_folder(str(project))
        with pytest.raises(LocalError, match="could not be read") as raised:
            build_archive(folder, read_project(folder))
        assert str(tmp_path) not in str(raised.value)
    finally:
        locked.chmod(0o644)


def test_requirement_check_is_fast_on_hostile_input() -> None:
    import time

    start = time.monotonic()
    with pytest.raises(LocalError):
        read_project_text("a" + "!a" * 40 + "$")
    assert time.monotonic() - start < 0.5


def test_symlink_leaving_the_folder_refuses_the_whole_run(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("private")
    (project / "link.txt").symlink_to(outside)
    folder = resolve_folder(str(project))
    with pytest.raises(LocalError, match="leaves the folder"):
        build_archive(folder, read_project(folder))


def test_symlink_inside_is_not_copied(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    (project / "alias.py").symlink_to(project / "src/demo_server/app.py")
    folder = resolve_folder(str(project))
    archive = build_archive(folder, read_project(folder))
    assert "srv/app/alias.py" not in names(archive.tar)
    assert any(item.startswith("alias.py") for item in archive.skipped)


@pytest.mark.parametrize(
    "dep", ["evil @ https://example.com/x.whl", "-r other.txt", "pkg\nrequests", "git+https://x/y"]
)
def test_dependencies_must_be_plain(tmp_path: Path, dep: str) -> None:
    project = make_project(tmp_path)
    (project / "pyproject.toml").write_text(PYPROJECT.replace('"httpx"', repr(dep).replace("'", '"')))
    with pytest.raises(LocalError, match="Dependency"):
        read_project(project)


def test_only_python_projects(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{}")
    with pytest.raises(LocalError, match="No pyproject.toml"):
        read_project(tmp_path)


def test_start_command_comes_from_the_console_script(tmp_path: Path) -> None:
    command = start_command(read_project(make_project(tmp_path)))
    assert command[:2] == ["/srv/venv/bin/python", "-c"]
    assert "'demo_server.app'" in command[2] and "'main'" in command[2]


def test_tree_digest_detects_any_change_and_survives_a_copy_run(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    before = tree_digest(project)
    folder = resolve_folder(str(project))
    build_archive(folder, read_project(folder))
    assert tree_digest(project) == before
    (project / ".env").write_text("changed")
    assert tree_digest(project) != before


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
        return subprocess.CompletedProcess(list(args), 0, b"", b"")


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


def test_parse_target_and_cli_errors(tmp_path: Path) -> None:
    assert parse_target("local:./x").kind == "local"
    with pytest.raises(TargetError):
        parse_target("local:  ")
    result = CliRunner().invoke(main, ["trust", f"local:{tmp_path / 'missing'}"])
    assert result.exit_code == 3 and "not a folder that exists" in result.output


def test_output_folder_inside_the_project_is_refused(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    result = CliRunner().invoke(main, ["trust", f"local:{project}", "--out", str(project / "cards")])
    assert result.exit_code == 3 and "inside the project folder" in result.output
    assert not (project / "cards").exists()


def test_server_py_layout_starts_without_a_console_script(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    (project / "pyproject.toml").write_text(PYPROJECT.split("[project.scripts]")[0])
    (project / "server.py").write_text("from fastmcp import FastMCP\nmcp = FastMCP('x')\n")
    command = start_command(read_project(project))
    assert "import server;server.mcp.run(transport='stdio')" in command[2]
    (project / "server.py").unlink()
    with pytest.raises(LocalError, match="No way to start"):
        start_command(read_project(project))
