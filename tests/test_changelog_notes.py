"""scripts/changelog.py: notes in changes/ become the [Unreleased] section."""

import os
import subprocess
from pathlib import Path

import pytest

from scripts import changelog

HEAD = "# Changelog\n\n## [Unreleased]\n"
LINKS = "\n[Unreleased]: https://example.invalid/compare\n"
TAIL = "\n## [1.0.0] - 2026-01-01\n\n- First.\n" + LINKS


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(changelog, "ROOT", tmp_path)
    (tmp_path / "changes").mkdir()
    (tmp_path / "changes/README.md").write_text("# Change notes\n")
    (tmp_path / "CHANGELOG.md").write_text(HEAD + TAIL)
    return tmp_path


def note(repo: Path, name: str, text: str) -> None:
    (repo / "changes" / name).write_bytes(text.encode("utf-8", "surrogateescape"))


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
    + [
        ("one.fixed.md", "- One.\n## [9.9.9]\n"),
        ("one.fixed.txt", "- One.\n"),
        (".one.md", "- One.\n"),
        ("one.fixed.md", "- One.\n- \n- Two.\n"),
    ]
    + [("one.fixed.md", "- One.\n ## [9.9.9]\n"), ("one.fixed.md", "- One.\n\n[1.0.0]: x\n")]
    + [("one.fixed.md", "- One.\r## [9.9.9]\n"), ("one.fixed.md", "- Not UTF-8: \udcff\n")],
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
    with pytest.raises(SystemExit, match="'fix'"):
        changelog.main(["build"])


@pytest.mark.parametrize("tail", [TAIL, LINKS, ""])
def test_a_wrapped_link_does_not_end_the_section(repo: Path, tail: str) -> None:
    old = HEAD + "\n### Changed\n\n- Follow the\n[migration guide](guide.md) before upgrading.\n"
    (repo / "CHANGELOG.md").write_text(old + tail)
    for name in ("one", "two"):
        note(repo, f"{name}.security.md", f"- {name}, see\n  [the guide](guide.md).\n")
        changelog.main(["build"])
    added = "\n### Security\n\n- one, see\n  [the guide](guide.md).\n- two, see\n  [the guide](guide.md).\n"
    assert log(repo) == old + added + tail


def test_a_heading_that_is_no_release_stops_the_run(repo: Path) -> None:
    (repo / "CHANGELOG.md").write_text(HEAD + "\n## Plans\n" + TAIL)
    note(repo, "one.fixed.md", "- One.\n")
    with pytest.raises(SystemExit, match="## Plans"):
        changelog.main(["build"])
    assert (repo / "changes/one.fixed.md").exists()


@pytest.mark.parametrize("linked", ["changes/one.fixed.md", "changes", "CHANGELOG.md"])
def test_links_are_refused(repo: Path, tmp_path_factory: pytest.TempPathFactory, linked: str) -> None:
    note(repo, "one.fixed.md", "- One.\n")
    outside = tmp_path_factory.mktemp("outside") / "target"
    (repo / linked).rename(outside)
    (repo / linked).symlink_to(outside)
    before = {path: path.read_text() for path in (outside, *outside.glob("*")) if path.is_file()}
    with pytest.raises(SystemExit, match="link"):
        changelog.main(["build"])
    assert {path: path.read_text() for path in before} == before
    assert (repo / linked).is_symlink()
    assert log(repo) == HEAD + TAIL


def test_a_run_cut_off_between_two_deletions_can_be_repeated(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    note(repo, "a.fixed.md", "- A.\n  More of A.\n")
    note(repo, "b.fixed.md", "- B.\n  More of B.\n- B, too.\n")
    unlink = Path.unlink

    def fail_at_b(path: Path, missing_ok: bool = False) -> None:
        if path.name == "b.fixed.md":
            raise OSError("cut off")
        unlink(path, missing_ok)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", fail_at_b)
        with pytest.raises(OSError, match="cut off"):
            changelog.main(["build"])
    once = log(repo)
    assert once.count("- B") == 2
    changelog.main(["build"])
    assert log(repo) == once
    assert [path.name for path in (repo / "changes").iterdir()] == ["README.md"]


def test_a_note_edited_during_the_build_is_kept(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    note(repo, "one.fixed.md", "- One.\n")
    swap = os.replace

    def edit_then_swap(source: str, target: Path) -> None:
        note(repo, "one.fixed.md", "- One.\n- Late.\n")
        swap(source, target)

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", edit_then_swap)
        with pytest.raises(SystemExit, match="'one.fixed.md': edited"):
            changelog.main(["build"])
    changelog.main(["build"])
    assert log(repo) == HEAD + "\n### Fixed\n\n- One.\n- Late.\n" + TAIL


def test_a_note_edited_while_another_is_deleted_is_kept(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    note(repo, "a.fixed.md", "- A.\n")
    note(repo, "b.fixed.md", "- B.\n")
    unlink = Path.unlink

    def edit_b(path: Path, missing_ok: bool = False) -> None:
        if path.name == "a.fixed.md":
            note(repo, "b.fixed.md", "- B.\n- Late.\n")
        unlink(path, missing_ok)

    monkeypatch.setattr(Path, "unlink", edit_b)
    with pytest.raises(SystemExit, match="'b.fixed.md': edited"):
        changelog.main(["build"])
    assert "- Late." in (repo / "changes/b.fixed.md").read_text()


def test_a_log_edited_during_the_build_is_not_overwritten(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    note(repo, "one.fixed.md", "- One.\n")
    join = changelog.join

    def edit_then_join(text: str, notes: list[changelog.Note]) -> tuple[str, str]:
        (repo / "CHANGELOG.md").write_text("# Newer\n")
        return join(text, notes)

    monkeypatch.setattr(changelog, "join", edit_then_join)
    with pytest.raises(SystemExit, match="edited during the build"):
        changelog.main(["build"])
    assert log(repo) == "# Newer\n"
    assert (repo / "changes/one.fixed.md").exists()
    assert sorted(path.name for path in repo.iterdir()) == ["CHANGELOG.md", "changes"]


def test_a_folder_that_cannot_be_listed_is_not_an_empty_one(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def deny(*_: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(os, "scandir", deny)
    monkeypatch.setattr(os, "listdir", deny)
    with pytest.raises(PermissionError):
        changelog.main(["build"])


def test_only_the_same_entry_word_for_word_is_left_out(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = HEAD + "\n### Fixed\n\n- One.\n  With more.\n- Two.\n"
    (repo / "CHANGELOG.md").write_text(old + TAIL)
    note(repo, "one.fixed.md", "- One.\n- Two.\n")
    changelog.main(["build"])
    assert log(repo) == old + "- One.\n" + TAIL
    assert "'one.fixed.md': already there, not added again: - Two." in capsys.readouterr().err


def test_a_failed_write_leaves_the_old_log_and_the_notes(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_: object) -> None:
        raise OSError("disk full")

    note(repo, "one.fixed.md", "- One.\n")
    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError, match="disk full"):
        changelog.main(["build"])
    assert log(repo) == HEAD + TAIL
    assert sorted(path.name for path in repo.iterdir()) == ["CHANGELOG.md", "changes"]
    assert (repo / "changes/one.fixed.md").exists()


def test_the_log_keeps_its_line_endings_and_its_mode(repo: Path) -> None:
    path = repo / "CHANGELOG.md"
    path.write_bytes((HEAD + "\n### Fixed\n" + TAIL).replace("\n", "\r\n").encode())
    path.chmod(0o640)
    note(repo, "one.fixed.md", "\ufeff- One\u2028more.\r\n  End")
    changelog.main(["build"])
    expected = HEAD + "\n### Fixed\n\n- One\u2028more.\n  End\n" + TAIL
    assert path.read_bytes().decode() == expected.replace("\n", "\r\n")
    assert path.stat().st_mode & 0o777 == 0o640


def test_mixed_line_endings_stop_the_run(repo: Path) -> None:
    (repo / "CHANGELOG.md").write_bytes((HEAD + TAIL).replace("\n", "\r\n", 1).encode())
    note(repo, "one.fixed.md", "- One.\n")
    with pytest.raises(SystemExit, match="line endings"):
        changelog.main(["build"])


def test_branches_that_differ_only_in_a_slash_get_their_own_notes(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    subprocess.run(["git", "init", "--quiet", str(repo)], check=True)
    names = []
    for branch in ("codex/fix/a-b", "codex/fix-a/b", "codex-fix-a-b"):
        subprocess.run(["git", "-C", str(repo), "symbolic-ref", "HEAD", f"refs/heads/{branch}"], check=True)
        changelog.main(["path", "fixed"])
        names.append(capsys.readouterr().out.strip())
        (repo / names[-1]).write_text(f"- {branch}.\n")
    assert names == [
        f"changes/{name}.fixed.md" for name in ("codex~fix~a-b", "codex~fix-a~b", "codex-fix-a-b")
    ]
    changelog.main(["build"])
    assert log(repo).count("- codex") == 3
