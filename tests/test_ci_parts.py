"""The CI split must never lose a test without a red check."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from collections import Counter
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


def test_a_node_id_matches_the_case_in_a_real_report(tmp_path: Path) -> None:
    test_file = tmp_path / "test_sample.py"
    test_file.write_text(
        "import pytest\n"
        "class TestA:\n"
        "    @pytest.mark.parametrize('v', ['a::b', 'x[1]', '\\x1b', 'é y'])\n"
        "    def test_x(self, v): pass\n"
        "def test_y(): pass\n",
        encoding="utf-8",
    )
    command = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "test_sample.py"]
    listed = subprocess.run(
        [*command, "--collect-only"], cwd=tmp_path, capture_output=True, text=True, check=True
    )
    subprocess.run([*command, "--junitxml=report.xml"], cwd=tmp_path, capture_output=True, check=True)
    cases = Counter(PARTS.junit_case(line) for line in listed.stdout.partition("\n\n")[0].splitlines())
    assert cases.total() == 5
    assert PARTS.executed(tmp_path / "report.xml") == cases


X, Y, Z = ("tests.test_a", "test_x"), ("tests.test_a", "test_y"), ("tests.test_a", "test_z")


@pytest.mark.parametrize(
    ("reports", "problem"),
    [
        ({1: [X], 2: [Y]}, None),
        ({1: [X, Y]}, "part 2 of 2 left no report"),
        ({1: [X], 2: []}, "tests.test_a::test_y ran 0 times, expected 1"),
        ({1: [X, Y], 2: [Y]}, "tests.test_a::test_y ran 2 times, expected 1"),
        ({1: [X], 2: [Z]}, "tests.test_a::test_y ran 0 times, expected 1"),
        ({1: [X], 2: [Y, Z]}, "tests.test_a::test_z ran 1 times, expected 0"),
        ({1: [X], 2: [], 3: [Y]}, "part 3 exists, but only 2 were expected"),
    ],
)
def test_the_gate_names_what_is_wrong(reports: dict[int, list[tuple[str, str]]], problem: str | None) -> None:
    counted = {part: Counter(cases) for part, cases in reports.items()}
    found = PARTS.problems(Counter([X, Y]), counted, 2)
    assert found == [] if problem is None else problem in found


def test_the_required_check_fails_after_a_failed_part() -> None:
    # GitHub counts a skipped required check as passed, so `test` may not be skipped with its parts.
    job = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]["test"]
    assert job["name"] == "test (${{ matrix.python-version }})"
    assert (job["needs"], job["if"]) == ("test-part", "${{ !cancelled() }}")
    first = job["steps"][0]
    assert first["env"] == {"RESULT": "${{ needs.test-part.result }}"}
    assert first["run"] == 'test "$RESULT" = success'
