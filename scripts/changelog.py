#!/usr/bin/env python3
"""One note per change in changes/, joined into CHANGELOG.md at release time.

python3 scripts/changelog.py path KIND        print the note file for this branch
python3 scripts/changelog.py build --dry-run  print [Unreleased] with the notes in it
python3 scripts/changelog.py build            write that to CHANGELOG.md, delete the notes
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# File name suffix and heading, in the order the headings take in the log.
KINDS = {
    "upgrade": "Upgrade notes",
    "added": "Added",
    "changed": "Changed",
    "removed": "Removed",
    "fixed": "Fixed",
    "security": "Security",
}


def read_notes(folder: Path) -> tuple[list[Path], dict[str, list[str]]]:
    """Every note and its lines by kind. Any bad note stops the run before a write."""
    found = folder.glob("*")  # not "*.md": a note saved wrongly must not be left out in silence
    paths = sorted(p for p in found if p.name != "README.md" and not p.name.startswith("."))
    entries: dict[str, list[str]] = {}
    for path in paths:
        _, dot, kind = path.stem.rpartition(".")
        if path.is_dir() or path.suffix != ".md" or not dot or kind not in KINDS:
            raise SystemExit(f"{path.name}: name it <branch>.<{'|'.join(KINDS)}>.md")
        lines = path.read_text(encoding="utf-8").strip().splitlines()
        if not lines or not lines[0].startswith("- ") or any(line.startswith("#") for line in lines):
            raise SystemExit(f"{path.name}: write the entry as it should read, from '- ', no headings")
        entries.setdefault(kind, []).extend(lines)
    return paths, entries


def join(log: str, entries: dict[str, list[str]]) -> tuple[str, str]:
    """The log with the entries under [Unreleased], and that section alone."""
    lines = log.split("\n")
    if "## [Unreleased]" not in lines:
        raise SystemExit("CHANGELOG.md has no '## [Unreleased]' heading")
    start = lines.index("## [Unreleased]")
    after = range(start + 1, len(lines))
    end = next((i for i in after if lines[i].startswith(("## ", "["))), len(lines))
    blocks = [[lines[start]]]  # the section's own text, then one block per "###" heading
    for line in lines[start + 1 : end]:
        if line.startswith("### "):
            blocks.append([line])
        else:
            blocks[-1].append(line)
    for block in blocks:
        while not block[-1].strip():
            block.pop()
    headings = [f"### {title}" for title in KINDS.values()]
    for kind, heading in zip(KINDS, headings, strict=True):
        if kind not in entries:
            continue
        found = next((block for block in blocks if block[0] == heading), None)
        if found is None:
            later = headings[headings.index(heading) + 1 :]
            at = next((i for i, block in enumerate(blocks) if block[0] in later), len(blocks))
            found = [heading, ""]
            blocks.insert(at, found)
        found.extend(entries[kind])
    section = [line for block in blocks for line in [*block, ""]]
    return "\n".join(lines[:start] + section + lines[end:]), "\n".join(section)


def main(argv: list[str]) -> None:
    if len(argv) == 2 and argv[0] == "path" and argv[1] in KINDS:
        command = ["git", "branch", "--show-current"]
        branch = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=True)
        if not branch.stdout.strip():
            raise SystemExit("not on a branch")
        print(f"changes/{branch.stdout.strip().replace('/', '-')}.{argv[1]}.md")
    elif argv in (["build"], ["build", "--dry-run"]):
        paths, entries = read_notes(ROOT / "changes")
        if not paths:
            print("No notes in changes/. CHANGELOG.md is unchanged.")
            return
        log = ROOT / "CHANGELOG.md"
        text, section = join(log.read_text(encoding="utf-8"), entries)
        if "--dry-run" in argv:
            print(section)
            return
        log.write_text(text, encoding="utf-8")
        for path in paths:
            path.unlink()
        print(f"Moved {len(paths)} note(s) into CHANGELOG.md.")
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
