#!/usr/bin/env python3
"""Split the CI test run into parts, and prove that the parts together ran every test.

select PART PARTS          print the test files of one part
verify PARTS RESULTS_DIR   compare the parts' JUnit files with what pytest collects now

Both take --release for the set that a plain `pytest` runs, which the publish workflow uses: it has no
PostgreSQL test, and the connector tests belong to the first part's session.
"""

from __future__ import annotations

import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

from _pytest.junitxml import bin_xml_escape, mangle_test_address

ROOT = Path(__file__).resolve().parents[2]
# Only the first part has PostgreSQL, and it runs the connector tests as their own session.
CONNECTOR = "tests/test_connector.py"
POSTGRES = "research/test_proofos_postgres.py"
FIRST_PART_SECONDS = 90
# Seconds of the slowest files on GitHub's machines, the mean of all four Python versions, without
# coverage except on 3.14. They only balance the parts: a file that is missing here still runs, and a
# stale number only makes one part longer than the others.
SECONDS = {
    "tests/redteam/test_redaction_boundaries.py": 107,
    "tests/test_authorization_probe.py": 68,
    "tests/test_release_tooling.py": 52,
    "tests/test_release_supply.py": 29,
    "tests/test_unread_configs.py": 27,
    "tests/test_redaction.py": 25,
    "tests/test_perf_algorithms.py": 20,
    "tests/proof/test_proof_before_action.py": 19,
    "tests/test_fleet_workers.py": 19,
    "tests/test_transport_hygiene.py": 17,
    "tests/proof/test_proof_attempt_evidence.py": 14,
    "tests/test_redaction_perf.py": 13,
    "tests/test_canary_observe.py": 12,
    "tests/test_connect_all.py": 11,
    "tests/test_hostile_fixture.py": 9,
    "tests/test_result_injection.py": 9,
    "tests/test_pin_waits_for_configs.py": 8,
    "tests/test_canary.py": 7,
    "tests/test_coverage.py": 7,
    "tests/test_shown_config_paths.py": 7,
    "tests/labs/test_conformance_probe.py": 6,
    "tests/redteam/test_redaction_corpus.py": 6,
    "tests/test_review_summary.py": 5,
}
DEFAULT_SECONDS = 1
Case = tuple[str, str]  # class and name, as JUnit writes them


def split(files: list[str], parts: int) -> list[list[str]]:
    """Every file in exactly one part, the slowest first, each into the part with the least work."""
    result: list[list[str]] = [[] for _ in range(parts)]
    load = [FIRST_PART_SECONDS] + [0] * (parts - 1)
    for file in sorted(files, key=lambda name: (-SECONDS.get(name, DEFAULT_SECONDS), name)):
        target = load.index(min(load))
        result[target].append(file)
        load[target] += SECONDS.get(file, DEFAULT_SECONDS)
    return [sorted(part) for part in result]


def unit_files(root: Path) -> list[str]:
    found = {path for pattern in ("test_*.py", "*_test.py") for path in (root / "tests").rglob(pattern)}
    return sorted({path.relative_to(root).as_posix() for path in found} - {CONNECTOR})


def first_part_extra(release: bool) -> str:
    return CONNECTOR if release else POSTGRES


def collected(release: bool = False) -> Counter[Case]:
    """Every test case that pytest finds now."""
    paths = [] if release else ["tests/", POSTGRES]
    command = [sys.executable, "-m", "pytest", "--collect-only", "-q", *paths]
    output = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True).stdout
    # The list of node IDs ends at the first empty line; a warning or the total follows it.
    return Counter(junit_case(line) for line in output.partition("\n\n")[0].splitlines())


def junit_case(node_id: str) -> Case:
    """The class and name that pytest's JUnit report gives this node ID."""
    names = mangle_test_address(node_id)
    return bin_xml_escape(".".join(names[:-1])), bin_xml_escape(names[-1])


def executed(report: Path) -> Counter[Case]:
    return Counter(
        (case.get("classname", ""), case.get("name", "")) for case in ET.parse(report).iter("testcase")
    )


def problems(expected: Counter[Case], reports: dict[int, Counter[Case]], parts: int) -> list[str]:
    """What is wrong with the parts together; empty when each collected test ran exactly once."""
    found = [f"part {part} of {parts} left no report" for part in range(1, parts + 1) if part not in reports]
    found += [
        f"part {part} exists, but only {parts} were expected" for part in sorted(reports) if part > parts
    ]
    ran = sum(reports.values(), Counter())
    found += [
        f"{classname}::{name} ran {ran[classname, name]} times, expected {expected[classname, name]}"
        for classname, name in sorted(expected.keys() | ran.keys())
        if ran[classname, name] != expected[classname, name]
    ]
    return found if expected else [*found, "pytest collected no tests"]


def verify(parts: int, results: Path, release: bool = False) -> int:
    expected = collected(release)
    reports: dict[int, Counter[Case]] = {}
    for report in results.glob("*/part-*-*.xml"):
        reports.setdefault(int(report.name.split("-")[1]), Counter()).update(executed(report))
    found = problems(expected, reports, parts)
    for line in found[:50]:
        print(line, file=sys.stderr)
    print(f"{len(found)} problems" if found else f"{expected.total()} tests ran once each, in {parts} parts")
    return 1 if found else 0


def main(arguments: list[str]) -> int:
    release = arguments[-1:] == ["--release"]
    match arguments[:-1] if release else arguments:
        case ["select", part, parts] if 1 <= int(part) <= int(parts):
            chosen = split(unit_files(ROOT), int(parts))[int(part) - 1]
            print("\n".join([*chosen, first_part_extra(release)] if part == "1" else chosen))
            return 0
        case ["verify", parts, results]:
            return verify(int(parts), Path(results), release)
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
