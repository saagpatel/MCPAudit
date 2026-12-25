#!/usr/bin/env python3
"""Split the CI test run into parts, and prove that the parts together ran every test.

select PART PARTS          print the test files of one part
verify PARTS RESULTS_DIR   compare the parts' JUnit files with what pytest collects now

A part that passed left its coverage data beside its JUnit files; the others count as missing.
"""

from __future__ import annotations

import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Only the first part has PostgreSQL, and it runs the connector tests as their own session.
CONNECTOR = "tests/test_connector.py"
POSTGRES = "research/test_proofos_postgres.py"
FIRST_PART_SECONDS = 65.0
# Rough seconds of the slowest files. They only balance the parts: a file that is missing here still
# runs, and a stale number only makes one part longer than the others.
SECONDS = {
    "tests/test_release_tooling.py": 159,
    "tests/test_canary_observe.py": 89,
    "tests/redteam/test_redaction_boundaries.py": 86,
    "tests/test_authorization_probe.py": 69,
    "tests/test_release_supply.py": 56,
    "tests/test_fleet_workers.py": 56,
    "tests/test_redaction_perf.py": 33,
    "tests/test_redaction.py": 30,
    "tests/test_connect_all.py": 26,
    "tests/test_examples.py": 24,
    "tests/test_perf_algorithms.py": 21,
    "tests/test_transport_hygiene.py": 17,
    "tests/test_hostile_fixture.py": 14,
    "tests/test_engine.py": 14,
    "tests/test_release_metadata.py": 10,
}
DEFAULT_SECONDS = 1.0
COLLECTED = re.compile(r"(\S+\.py): (\d+)")


def split(files: list[str], parts: int) -> list[list[str]]:
    """Every file in exactly one part, the slowest first, each into the part with the least work."""
    result: list[list[str]] = [[] for _ in range(parts)]
    load = [FIRST_PART_SECONDS] + [0.0] * (parts - 1)
    for file in sorted(files, key=lambda name: (-SECONDS.get(name, DEFAULT_SECONDS), name)):
        target = load.index(min(load))
        result[target].append(file)
        load[target] += SECONDS.get(file, DEFAULT_SECONDS)
    return [sorted(part) for part in result]


def unit_files(root: Path) -> list[str]:
    found = {path for pattern in ("test_*.py", "*_test.py") for path in (root / "tests").rglob(pattern)}
    return sorted({path.relative_to(root).as_posix() for path in found} - {CONNECTOR})


def collected() -> dict[str, int]:
    """Test cases per file, as pytest itself finds them."""
    command = [sys.executable, "-m", "pytest", "--collect-only", "-qq", "tests/", POSTGRES]
    output = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True).stdout
    return {m[1]: int(m[2]) for line in output.splitlines() if (m := COLLECTED.fullmatch(line.strip()))}


def executed(report: Path, files: list[str]) -> dict[str, int]:
    """Distinct test cases per file in one JUnit report."""
    modules = {file.removesuffix(".py").replace("/", "."): file for file in files}
    cases = {(case.get("classname", ""), case.get("name", "")) for case in ET.parse(report).iter("testcase")}
    counts: Counter[str] = Counter()
    for classname, _ in cases:
        name = classname
        while name and name not in modules:
            name = name.rpartition(".")[0]
        counts[modules.get(name, f"unknown module {classname!r}")] += 1
    return dict(counts)


def problems(expected: dict[str, int], reports: dict[int, list[dict[str, int]]], parts: int) -> list[str]:
    """What is wrong with the parts together; empty when each collected test ran in exactly one part."""
    found = [f"part {part} of {parts} did not pass" for part in range(1, parts + 1) if not reports.get(part)]
    ran: Counter[str] = Counter()
    where: dict[str, list[int]] = {}
    for part, results in sorted(reports.items()):
        for result in results:
            ran.update(result)
            for file in result:
                where.setdefault(file, []).append(part)
    found += [
        f"{file} ran in more than one session: parts {p}" for file, p in sorted(where.items()) if len(p) > 1
    ]
    for file in sorted(expected.keys() | ran.keys()):
        if ran[file] != expected.get(file, 0):
            found.append(f"{file}: {ran[file]} of {expected.get(file, 0)} collected tests ran")
    return found if expected else [*found, "pytest collected no tests"]


def passed_reports(results: Path, files: list[str]) -> dict[int, list[dict[str, int]]]:
    """The JUnit counts of each part that passed."""
    reports: dict[int, list[dict[str, int]]] = {}
    for marker in sorted(results.glob("*/coverage.*")):
        part = int(marker.name.split(".")[1])
        reports[part] = [
            executed(report, files) for report in sorted(marker.parent.glob(f"part-{part}-*.xml"))
        ]
    return reports


def verify(parts: int, results: Path) -> int:
    expected = collected()
    found = problems(expected, passed_reports(results, list(expected)), parts)
    for line in found:
        print(line, file=sys.stderr)
    if not found:
        print(f"{sum(expected.values())} tests in {len(expected)} files ran once each, in {parts} parts")
    return 1 if found else 0


def main(arguments: list[str]) -> int:
    match arguments:
        case ["select", part, parts] if 1 <= int(part) <= int(parts):
            chosen = split(unit_files(ROOT), int(parts))[int(part) - 1]
            print("\n".join([*chosen, POSTGRES] if part == "1" else chosen))
            return 0
        case ["verify", parts, results]:
            return verify(int(parts), Path(results))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
