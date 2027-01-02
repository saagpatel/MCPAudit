#!/usr/bin/env python3
"""One note per change in changes/, joined into CHANGELOG.md at release time.

python3 scripts/changelog.py path KIND        print the note file for this branch
python3 scripts/changelog.py build --dry-run  print [Unreleased] with the notes in it
python3 scripts/changelog.py build            write that to CHANGELOG.md, delete the notes

Run one build at a time, and edit neither the log nor the notes meanwhile: an edit is noticed up to the
moment before a file is replaced or deleted, not in that moment. If a build is cut off, run it again:
an entry that is already there word for word is not added twice.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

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
RELEASE = re.compile(r"## \[?(Unreleased|v?\d+\.)")
RELEASE_LINK = re.compile(r"\[(Unreleased|v?\d+\.[^]]*)\]:")


class Note(NamedTuple):
    path: Path
    kind: str
    raw: bytes
    lines: list[str]


def read_notes(folder: Path) -> list[Note]:
    """Every note in the folder. Any bad note stops the run before a write."""
    if folder.is_symlink() or not folder.is_dir():
        raise SystemExit("changes/ is missing, or a link instead of a folder")
    # Every name, not "*.md": a note saved wrongly must not be left out in silence.
    paths = sorted(p for p in folder.iterdir() if p.name not in ("README.md", ".DS_Store"))
    for path in paths:  # all of them, before the first is read
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"{path.name!r}: only plain files belong in changes/, no folders and no links")
        _, dot, kind = path.stem.rpartition(".")
        if path.suffix != ".md" or not dot or kind not in KINDS:
            raise SystemExit(f"{path.name!r}: name it <branch>.<{'|'.join(KINDS)}>.md")
    notes = []
    for path in paths:
        raw = path.read_bytes()
        try:
            text = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
        except UnicodeDecodeError:
            raise SystemExit(f"{path.name!r}: not UTF-8 text") from None
        lines = text.strip().split("\n")
        if not lines[0].startswith("- ") or any(re.match(r"(?!- +\S|  )\s*\S", line) for line in lines):
            raise SystemExit(
                f"{path.name!r}: start each entry with '- ', indent its other lines by two spaces"
            )
        notes.append(Note(path, path.stem.rpartition(".")[2], raw, lines))
    return notes


def section_end(lines: list[str], start: int) -> int:
    """The next release heading or, before the first release, the version links that close the log."""
    for i in range(start + 1, len(lines)):
        if RELEASE.match(lines[i]):
            return i
        if lines[i].startswith("## "):
            raise SystemExit(f"CHANGELOG.md: '{lines[i]}' under [Unreleased] is not a release heading")
    end = len(lines)
    for i in range(len(lines) - 1, start, -1):
        if RELEASE_LINK.match(lines[i]):
            end = i
        elif lines[i].strip():
            break
    return end


def entries(lines: list[str]) -> list[str]:
    """Each '- ' entry with the lines that belong to it."""
    return [entry.rstrip() for entry in re.split(r"\n(?=- )", "\n".join(lines))]


def join(log: str, notes: list[Note]) -> tuple[str, str]:
    """The log with the notes under [Unreleased], and that section alone."""
    lines = log.split("\n")
    if "## [Unreleased]" not in lines:
        raise SystemExit("CHANGELOG.md has no '## [Unreleased]' heading")
    start = lines.index("## [Unreleased]")
    end = section_end(lines, start)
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
        new = [(note.path, entry) for note in notes if note.kind == kind for entry in entries(note.lines)]
        if not new:
            continue
        found = next((block for block in blocks if block[0] == heading), None)
        if found is None:
            later = headings[headings.index(heading) + 1 :]
            at = next((i for i, block in enumerate(blocks) if block[0] in later), len(blocks))
            found = [heading]
            blocks.insert(at, found)
        if len(found) == 1:
            found.append("")
        for path, entry in new:
            if entry in entries(found):
                print(f"{path.name!r}: already there, not added again: {entry}", file=sys.stderr)
            else:
                found.extend(entry.split("\n"))
    section = [line for block in blocks for line in [*block, ""]]
    return "\n".join(lines[:start] + section + lines[end:]), "\n".join(section)


def replace(path: Path, old: bytes, text: str) -> None:
    """Swap in the new text whole, so that a run that is cut off leaves the old file."""
    handle, name = tempfile.mkstemp(prefix=f"{path.name}.", dir=path.parent)
    try:
        with open(handle, "w", encoding="utf-8", newline="") as file:
            file.write(text)
        shutil.copymode(path, name)
        if path.read_bytes() != old:
            raise SystemExit(f"{path.name} was edited during the build. Nothing is changed, run it again")
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def main(argv: list[str]) -> None:
    if len(argv) == 2 and argv[0] == "path" and argv[1] in KINDS:
        command = ["git", "branch", "--show-current"]
        branch = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=True)
        if not branch.stdout.strip():
            raise SystemExit("not on a branch")
        # Git allows no "~" in a branch name, so two branches never share a note file.
        print(f"changes/{branch.stdout.strip().replace('/', '~')}.{argv[1]}.md")
    elif argv in (["build"], ["build", "--dry-run"]):
        notes = read_notes(ROOT / "changes")
        if not notes:
            print("No notes in changes/. CHANGELOG.md is unchanged.")
            return
        log = ROOT / "CHANGELOG.md"
        if log.is_symlink() or not log.is_file():
            raise SystemExit("CHANGELOG.md is missing, or a link instead of a file")
        raw = log.read_bytes()
        old = raw.decode("utf-8")
        newline = "\r\n" if "\r\n" in old else "\n"
        plain = old.replace("\r\n", "\n")
        if plain.replace("\n", newline) != old:
            raise SystemExit("CHANGELOG.md mixes two kinds of line endings")
        text, section = join(plain, notes)
        if "--dry-run" in argv:
            print(section)
            return
        replace(log, raw, text.replace("\n", newline))
        edited = []
        for note in notes:
            if note.path.read_bytes() == note.raw:
                note.path.unlink()
            else:
                edited.append(note)
        if edited:
            names = ", ".join(repr(note.path.name) for note in edited)
            raise SystemExit(
                f"{names}: edited during the build and kept. Check CHANGELOG.md, then run it again"
            )
        print(f"Moved {len(notes)} note(s) into CHANGELOG.md.")
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
