"""scripts/changelog.py: notes in changes/ become the [Unreleased] section."""

import subprocess
from pathlib import Path

import pytest

from scripts import changelog

HEAD = "# Changelog\n\n## [Unreleased]\n"
TAIL = "\n## [1.0.0] - 2026-01-01\n\n- First.\n\n[Unreleased]: https://example.invalid/compare\n"


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(changelog, "ROOT", tmp_path)
    (tmp_path / "changes").mkdir()
    (tmp_path / "changes/README.md").write_text("# Change notes\n")
    (tmp_path / "CHANGELOG.md").write_text(HEAD + TAIL)
    return tmp_path


def note(repo: Path, name: str, text: str) -> None:
    (repo / "changes" / name).write_text(text)


def log(repo: Path) -> str:
    return (repo / "CHANGELOG.md").read_text()


def test_headings_take_a_fixed_order(repo: Path) -> None:
    note(repo, "a.security.md", "- S.\n")
    note(repo, "b.fixed.md", "- F.\n")
    note(repo, "c.upgrade.md", "- U.\n")
    note(repo, "d.added.md", "- A.\n  More of A.\n")
    changelog.main(["build"])
    assert log(repo) == (
        HEAD + "\n### Upgrade notes\n\n- U.\n\n### Added\n\n- A.\n  More of A.\n\n"
        "### Fixed\n\n- F.\n\n### Security\n\n- S.\n" + TAIL
    )


def test_existing_entries_stay_and_notes_follow_them(repo: Path) -> None:
    (repo / "CHANGELOG.md").write_text(HEAD + "\n### Added\n\n- Old.\n\n### Fixed\n\n- Older fix.\n" + TAIL)
    note(repo, "one.added.md", "- One.\n")
    note(repo, "two.added.md", "- Two.\n")
    note(repo, "three.changed.md", "- Three.\n")
    changelog.main(["build"])
    assert log(repo) == (
        HEAD + "\n### Added\n\n- Old.\n- One.\n- Two.\n\n### Changed\n\n- Three.\n\n"
        "### Fixed\n\n- Older fix.\n" + TAIL
    )
    assert [path.name for path in (repo / "changes").iterdir()] == ["README.md"]


def test_no_notes_and_a_second_run_change_nothing(repo: Path) -> None:
    changelog.main(["build"])
    assert log(repo) == HEAD + TAIL
    note(repo, "one.fixed.md", "- One.\n")
    changelog.main(["build"])
    once = log(repo)
    changelog.main(["build"])
    assert log(repo) == once


def test_a_dry_run_prints_the_section_and_writes_nothing(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    note(repo, "one.fixed.md", "- One.\n")
    changelog.main(["build", "--dry-run"])
    assert capsys.readouterr().out == "## [Unreleased]\n\n### Fixed\n\n- One.\n\n"
    assert log(repo) == HEAD + TAIL
    assert (repo / "changes/one.fixed.md").exists()


@pytest.mark.parametrize(
    ("name", "text"),
    [("one.md", "- One.\n"), ("one.fix.md", "- One.\n"), ("one.fixed.md", ""), ("one.fixed.md", "One.\n")]
    + [("one.fixed.md", "- One.\n## [9.9.9]\n"), ("one.fixed.txt", "- One.\n")],
)
def test_a_bad_note_stops_before_any_write(repo: Path, name: str, text: str) -> None:
    note(repo, "good.added.md", "- Good.\n")
    note(repo, name, text)
    with pytest.raises(SystemExit):
        changelog.main(["build"])
    assert log(repo) == HEAD + TAIL
    assert (repo / "changes/good.added.md").exists()


def test_a_note_in_a_folder_is_not_left_out_in_silence(repo: Path) -> None:
    (repo / "changes/fix").mkdir()
    note(repo, "fix/one.fixed.md", "- One.\n")
    with pytest.raises(SystemExit, match="fix: name it"):
        changelog.main(["build"])


def test_path_turns_every_slash_of_the_branch_into_a_dash(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    subprocess.run(["git", "init", "--quiet", "--initial-branch=codex/fix/a-b", str(repo)], check=True)
    changelog.main(["path", "fixed"])
    assert capsys.readouterr().out == "changes/codex-fix-a-b.fixed.md\n"
