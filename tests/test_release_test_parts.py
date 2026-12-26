"""The publish workflow tests a release in parts. Nothing may be built unless every test passed once."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ".github/scripts/test_parts.py"
JOBS: dict[str, Any] = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8"))[
    "jobs"
]
RUN_PART = "Run this part of the release tests"
VERIFY = "Require every release test to have run once"
PARTS = JOBS["release-tests"]["strategy"]["matrix"]["part"]


def _step(job: str, name: str) -> dict[str, Any]:
    (step,) = [step for step in JOBS[job]["steps"] if step.get("name") == name]
    return dict(step)


def _select(part: int, parts: int) -> list[str]:
    command = [sys.executable, SCRIPT, "select", str(part), str(parts), "--release"]
    return subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()


def test_the_parts_hold_every_file_of_a_plain_pytest_run_once() -> None:
    chosen = [file for part in PARTS for file in _select(part, len(PARTS))]
    on_disk = {
        path.relative_to(ROOT).as_posix()
        for pattern in ("test_*.py", "*_test.py")
        for path in (ROOT / "tests").rglob(pattern)
    }
    assert sorted(chosen) == sorted(on_disk)


def test_the_build_needs_every_part_and_the_parts_can_only_read() -> None:
    tests, build = JOBS["release-tests"], JOBS["build"]
    assert PARTS == [1, 2, 3, 4]
    assert build["needs"] == ["validate-dispatch-ref", "release-tests"]
    assert build["if"] == "${{ !inputs.resume && needs.release-tests.result == 'success' }}"
    assert JOBS["consumer-smoke"]["needs"] == "build"
    assert "needs.build.result == 'success'" in JOBS["publish"]["if"]
    for job in (tests, build):
        assert "continue-on-error" not in job
        assert not any("continue-on-error" in step for step in job["steps"])
    assert tests["permissions"] == {"contents": "read"}
    assert "environment" not in tests
    text = yaml.safe_dump(tests)
    assert "secrets." not in text and "github.token" not in text
    source = tests["steps"][0]["with"]
    assert (source["ref"], source["persist-credentials"]) == ("${{ inputs.commit }}", False)


def test_no_code_of_the_release_runs_before_its_authorization() -> None:
    authorize, tests = JOBS["authorize-release"], JOBS["release-tests"]
    assert authorize["needs"] == "validate-dispatch-ref" and tests["needs"] == "authorize-release"
    build = JOBS["build"]["steps"]
    install = [step.get("name") for step in build].index("Install locked dependencies")
    # The very same steps as in the build, up to the point where the build installs the release.
    assert authorize["steps"] == build[:install]
    assert "--require-publishable" in authorize["steps"][-1]["run"]
    assert "environment" not in authorize and "permissions" not in authorize


def test_the_build_proves_the_parts_and_the_other_gates_before_it_builds() -> None:
    names = [step.get("name", "") for step in JOBS["build"]["steps"]]
    order = [
        "Download the results of every test part",
        VERIFY,
        "Run release quality gate",
        "Build wheel and sdist",
        "Upload exact candidate artifacts",
    ]
    assert [name for name in names if name in order] == order
    gate = _step("build", "Run release quality gate")["run"]
    for command in ("check_advisories.py", "ruff check", "ruff format --check", "mypy .", "uv lock --check"):
        assert command in gate
    assert f"verify {len(PARTS)} " in _step("build", VERIFY)["run"]
    assert f'select "$PART" {len(PARTS)} ' in _step("release-tests", RUN_PART)["run"]


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """A small project with the real split script, and a `uv` that only starts this Python."""
    source = tmp_path / "source"
    (source / "tests").mkdir(parents=True)
    (source / ".github/scripts").mkdir(parents=True)
    shutil.copy2(ROOT / SCRIPT, source / SCRIPT)
    (source / "pyproject.toml").write_text('[tool.pytest.ini_options]\ntestpaths = ["tests"]\n')
    for name in ("connector", "a", "b", "c", "d", "e"):
        (source / f"tests/test_{name}.py").write_text(f"def test_{name}() -> None:\n    assert True\n")
    fake = tmp_path / "bin/uv"
    fake.parent.mkdir()
    fake.write_text(
        '#!/bin/sh\nshift 2\nif [ "$1" = python ]; then shift; exec "$PYTHON" "$@"; fi\n'
        'exec "$PYTHON" -m "$@"\n'
    )
    fake.chmod(0o755)
    return tmp_path


def _bash(project: Path, script: str, runner_temp: Path, part: int = 0) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": f"{project / 'bin'}{os.pathsep}/usr/bin{os.pathsep}/bin",
        "PYTHON": sys.executable,
        "RUNNER_TEMP": str(runner_temp),
        "PART": str(part),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=project / "source",
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _run_parts(project: Path) -> tuple[list[int], Path]:
    """Every part on its own machine, as the workflow does it, and the results in one folder."""
    results = project / "build/release-tests"
    codes = []
    for part in PARTS:
        temp = project / f"runner-{part}"
        temp.mkdir()
        codes.append(_bash(project, _step("release-tests", RUN_PART)["run"], temp, part).returncode)
        shutil.copytree(temp / "part", results / f"release-tests-part-{part}")
    return codes, results


def test_the_workflow_commands_pass_when_every_test_passed_once(project: Path) -> None:
    codes, results = _run_parts(project)
    assert codes == [0, 0, 0, 0]
    verify = _step("build", VERIFY)["run"]
    done = _bash(project, verify, results.parent)
    assert done.returncode == 0, done.stderr
    assert "6 tests ran once each, in 4 parts" in done.stdout
    # A part that left no report, and a part that ran twice, each stop the build.
    missing = results / "release-tests-part-2"
    missing.rename(project / "moved")
    lost = _bash(project, verify, results.parent)
    assert lost.returncode == 1 and "part 2 of 4 left no report" in lost.stderr
    (project / "moved").rename(missing)
    shutil.copytree(results / "release-tests-part-1", results / "again")
    twice = _bash(project, verify, results.parent)
    assert twice.returncode == 1 and "ran 2 times, expected 1" in twice.stderr


def test_one_failing_test_fails_its_part(project: Path) -> None:
    (project / "source/tests/test_c.py").write_text("def test_c() -> None:\n    assert False\n")
    codes, _ = _run_parts(project)
    assert sorted(codes) == [0, 0, 0, 1]


def test_a_file_that_no_part_knows_stops_the_build(project: Path) -> None:
    _, results = _run_parts(project)
    (project / "source/tests/test_new.py").write_text("def test_new() -> None:\n    pass\n")
    late = _bash(project, _step("build", VERIFY)["run"], results.parent)
    assert late.returncode == 1 and "tests.test_new::test_new ran 0 times, expected 1" in late.stderr
