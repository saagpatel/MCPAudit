# Change notes

Each change adds its own note here and leaves `CHANGELOG.md` alone, so that changes made side by
side do not collide there. A change that users would not notice needs no note.

1. `python3 scripts/changelog.py path fixed` prints the file name for your branch. Kinds: `upgrade`,
   `added`, `changed`, `removed`, `fixed`, `security`.
2. Write the entry in that file as it should read in the log, starting with `- `, its other lines
   indented by two spaces. If the file is already there, add to it.

To correct an entry that is still a note, edit the note. Edit `CHANGELOG.md` itself only to correct
text that is already in it, or for a release.

At release, `python3 scripts/changelog.py build` moves the notes under `[Unreleased]` and deletes
them. Add `--dry-run` to look first. Commit the
notes first, run one build at a time, and edit neither the log nor the notes meanwhile. If a build
is cut off, run it again before you edit the log: an entry that is already there word for word is
not added twice.
