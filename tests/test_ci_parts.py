"""The CI split must never lose a test without a red check."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("test_parts", ROOT / ".github/scripts/test_parts.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PARTS = _script()


@pytest.mark.parametrize("parts", [1, 2, 3, 4])
def test_every_file_is_in_exactly_one_part(parts: int) -> None:
    files = [*PARTS.unit_files(ROOT), "tests/test_added_tomorrow.py"]
    chosen = PARTS.split(files, parts)
    assert len(chosen) == parts and all(chosen)
    assert sorted(file for part in chosen for file in part) == sorted(files)


def test_executed_counts_distinct_cases_per_file(tmp_path: Path) -> None:
    report = tmp_path / "part-1-unit.xml"
    report.write_text(
        '<testsuites><testsuite><testcase classname="tests.test_a" name="test_x[1]" />'
        '<testcase classname="tests.test_a.TestA" name="test_x" />'
        '<testcase classname="tests.test_a.TestA" name="test_x" />'
        '<testcase classname="tests.test_ab" name="test_x" /></testsuite></testsuites>',
        encoding="utf-8",
    )
    assert PARTS.executed(report, ["tests/test_a.py", "tests/test_ab.py"]) == {
        "tests/test_a.py": 2,
        "tests/test_ab.py": 1,
    }


@pytest.mark.parametrize(
    ("reports", "problem"),
    [
        ({1: [{"a.py": 2}], 2: [{"b.py": 1}]}, None),
        ({1: [{"a.py": 2}]}, "part 2 of 2 did not pass"),
        ({1: [{"a.py": 2}], 2: [{}]}, "b.py: 0 of 1 collected tests ran"),
        ({1: [{"a.py": 1}], 2: [{"b.py": 1}]}, "a.py: 1 of 2 collected tests ran"),
        ({1: [{"a.py": 2}], 2: [{"b.py": 1, "a.py": 2}]}, "a.py ran in more than one session: parts [1, 2]"),
        ({1: [{"a.py": 2}], 2: [{"b.py": 1}], 3: [{"c.py": 1}]}, "c.py: 1 of 0 collected tests ran"),
    ],
)
def test_the_gate_names_what_is_missing(
    reports: dict[int, list[dict[str, int]]], problem: str | None
) -> None:
    found = PARTS.problems({"a.py": 2, "b.py": 1}, reports, 2)
    assert found == [] if problem is None else problem in found


def test_a_failed_part_counts_as_missing(tmp_path: Path) -> None:
    report = '<testsuite><testcase classname="tests.test_a" name="test_x" /></testsuite>'
    for part in (1, 2):
        folder = tmp_path / f"test-part-3.12-{part}"
        folder.mkdir()
        (folder / f"part-{part}-unit.xml").write_text(report, encoding="utf-8")
    (tmp_path / "test-part-3.12-1/coverage.1").touch()
    assert PARTS.passed_reports(tmp_path, ["tests/test_a.py"]) == {1: [{"tests/test_a.py": 1}]}


def test_the_required_check_runs_after_a_failed_part() -> None:
    # GitHub counts a skipped required check as passed, so `test` may not be skipped with its parts.
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    assert jobs["test"]["needs"] == "test-part"
    assert jobs["test"]["if"] == "${{ !cancelled() }}"
    assert jobs["test"]["name"] == "test (${{ matrix.python-version }})"
