"""local:PATH, the folder part: a filtered copy, never a secret, folder unchanged. No containers."""

from __future__ import annotations

import io
import shutil
import tarfile
import time
from pathlib import Path

import pytest

from mcp_audit.trust.local import (
    LocalError,
    build_archive,
    read_project,
    resolve_folder,
    start_command,
    tree_digest,
)
from tests.test_trust_proxy_isolation import SECRET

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


def test_requirement_check_is_fast_on_hostile_input(tmp_path: Path) -> None:
    project = _pyproject(tmp_path, dependency='"a' + "!a" * 40 + '$"')
    start = time.monotonic()
    with pytest.raises(LocalError):
        read_project(project)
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


def test_server_py_layout_starts_without_a_console_script(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    (project / "pyproject.toml").write_text(PYPROJECT.split("[project.scripts]")[0])
    (project / "server.py").write_text("from fastmcp import FastMCP\nmcp = FastMCP('x')\n")
    command = start_command(read_project(project))
    assert "import server;server.mcp.run(transport='stdio')" in command[2]
    (project / "server.py").unlink()
    with pytest.raises(LocalError, match="No way to start"):
        start_command(read_project(project))


def _pyproject(tmp_path: Path, extra: str = "", **changes: str) -> Path:
    text = PYPROJECT
    for old, new in changes.items():
        text = text.replace(
            {"description": '"demo"', "dependency": '"httpx"', "name": '"demo-server"'}[old], new
        )
    (tmp_path / "pyproject.toml").write_text(text + extra)
    return tmp_path


def test_project_text_is_cleaned_before_it_reaches_an_error(tmp_path: Path) -> None:
    _pyproject(tmp_path, dependency=f'"lib @ https://user:{SECRET}@index.example.test/lib.whl"')
    with pytest.raises(LocalError, match="Dependency") as caught:
        read_project(tmp_path)
    assert SECRET not in str(caught.value)
    with pytest.raises(LocalError, match="plain project name"):
        read_project(_pyproject(tmp_path, name='"demo\\n<b>x"'))


@pytest.mark.parametrize(
    "name",
    "prod.env app.env.local .mcp.json token.json .htpasswd terraform.tfstate .secrets.toml token.pickle "
    "gcp-oauth.keys.json google_credentials.json .credentials.json my-service-account.json api_key.txt "
    "clientSecret.json .token credentials.json.bak credentials.md passwords.md secrets.ts "
    "auth.json kubeconfig".split(),
)
def test_other_common_secret_files_are_left_out(tmp_path: Path, name: str) -> None:
    project = make_project(tmp_path)
    (project / name).write_text(SENTINEL)
    (project / ".claude").mkdir()
    (project / ".claude/settings.local.json").write_text(SENTINEL)
    archive = build_archive(project.resolve(), read_project(project))
    assert SENTINEL.encode() not in archive.tar and {name, ".claude/"} <= set(archive.skipped)


@pytest.mark.parametrize(
    "extra",
    [
        '\n[tool.uv.sources]\nHTTPX = { path = "../httpx" }\n',
        '\n[[tool.uv.index]]\nurl = "https://index.example.test/simple"\n',
        '\n[tool.uv]\nextra-index-url = ["https://index.example.test/simple"]\n',
        '\n[[tool.poetry.source]]\nname = "x"\nurl = "https://index.example.test/simple"\n',
    ],
)
def test_a_dependency_from_another_source_is_not_swapped_for_a_public_one(tmp_path: Path, extra: str) -> None:
    with pytest.raises(LocalError, match="another (package )?source"):
        read_project(_pyproject(tmp_path, extra))


def test_dependencies_filled_in_by_a_build_are_refused(tmp_path: Path) -> None:
    text = PYPROJECT.replace('dependencies = ["fastmcp>=4,<5", "httpx"]', 'dynamic = ["dependencies"]')
    (tmp_path / "pyproject.toml").write_text(text)
    with pytest.raises(LocalError, match="dynamic"):
        read_project(tmp_path)


def test_a_folder_that_cannot_be_read_is_never_called_unchanged(tmp_path: Path) -> None:
    locked = make_project(tmp_path) / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        with pytest.raises(OSError):
            tree_digest(tmp_path / "demo")
    finally:
        locked.chmod(0o755)


def test_code_about_secrets_is_copied_but_not_what_lies_beside_it(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    package = project / "src/secret_manager"
    package.mkdir()
    for name in ("__init__.py", "token_store.py", "tokenizer.json"):
        (package / name).write_text("x = 1\n")
    (package / "secrets.yaml").write_text(SENTINEL)
    (project / "src/secrets").mkdir()
    (project / "src/secrets/__init__.py").write_text("x = 1\n")
    (project / "src/secrets/prod.yaml").write_text(SENTINEL)
    (project / "src/client_secrets").mkdir()
    (project / "src/client_secrets/__init__.py").write_text("x = 1\n")
    (project / "src/client_secrets/prod.yaml").write_text(SENTINEL)
    (project / "token-guide.md").write_text("How to get a token.")
    (project / ".secrets").mkdir()
    (project / ".secrets/__init__.py").write_text(SENTINEL)
    archive = build_archive(project.resolve(), read_project(project))
    assert SENTINEL.encode() not in archive.tar
    assert {".secrets/", "src/secret_manager/secrets.yaml", "src/secrets/prod.yaml"} <= set(archive.skipped)
    kept = {
        f"srv/app/src/secret_manager/{name}" for name in ("__init__.py", "token_store.py", "tokenizer.json")
    }
    kept |= {"srv/app/src/secrets/__init__.py", "srv/app/token-guide.md"}
    assert kept <= set(names(archive.tar))


def test_dependencies_as_poetry_writes_them(tmp_path: Path) -> None:
    lines = ["httpx (>=0.27,<0.29)", "mcp[cli] (>=1.2.0,<2.0.0) ; python_version > '3.10'"]
    _pyproject(tmp_path, dependency=", ".join(f'"{line}"' for line in lines))
    assert read_project(tmp_path).dependencies[1:] == [
        "httpx>=0.27,<0.29",
        "mcp[cli]>=1.2.0,<2.0.0 ; python_version > '3.10'",
    ]
    for hidden in ("\\r", "\\u2028"):
        _pyproject(tmp_path, dependency=f"\"httpx; python_version>'3'{hidden}--index-url https://x.example\"")
        with pytest.raises(LocalError, match="Dependency"):
            read_project(tmp_path)


def test_the_script_that_starts_the_server_is_chosen(tmp_path: Path) -> None:
    text = PYPROJECT.replace(
        'demo-server = "demo_server.app:main"', 'dev = "a.dev:run"\nmy-mcp = "a.app:main"'
    )
    (tmp_path / "pyproject.toml").write_text(text)
    assert "'a.app'" in start_command(read_project(tmp_path))[2]
