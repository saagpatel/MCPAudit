"""Trust diff: a pure comparison of saved cards. No containers."""

from __future__ import annotations

from pathlib import Path

from mcp_audit.models import ToolInfo
from mcp_audit.trust.diff import diff_cards, load_cards, normalize_host, normalize_path
from mcp_audit.trust.diff_render import html, terminal
from mcp_audit.trust.models import (
    FileChange,
    NetworkEvent,
    Observation,
    PackageRef,
    Phase,
    Resolution,
    ToolSummary,
    VerdictCard,
)
from mcp_audit.trust.session import summarize_tool
from mcp_audit.trust.shown import cleaned
from mcp_audit.trust.verdict import build_card


def card(
    version: str,
    *,
    files: tuple[str, ...] = (),
    host: str | None = None,
    tools: tuple[str, ...] = ("read_a", "read_b"),
    desc: str = "reads",
) -> VerdictCard:
    resolution = Resolution(
        input="npm:demo",
        kind="npm",
        server_name="demo",
        package=PackageRef(registry_type="npm", identifier="demo", version=version),
    )
    net = [NetworkEvent(kind="tcp", host=host, port=443, sni=host)] if host else []
    changes = [FileChange(path=p, change="added", in_home=False) for p in files]
    phases = [
        Phase(name="startup"),
        Phase(name="tool:read_a", tool="read_a", file_changes=changes, network=net),
        Phase(name="shutdown"),
    ]
    obs = Observation(
        mode="container",
        status="complete",
        tools_listed=True,
        tools=[ToolSummary(name=t, description=desc, read_only_hint=True, exercised=True) for t in tools],
        phases=phases,
    )
    return build_card(resolution, obs, [], None)


def test_one_file_and_one_host_give_exactly_two_lines() -> None:
    old = [card("1.0.0"), card("1.0.0")]
    new = [
        card("1.1.0", files=("/data/out.txt",), host="Evil.Example."),
        card("1.1.0", files=("/data/out.txt",), host="evil.example"),
    ]
    diff = diff_cards(old, new)
    assert [c.text for c in diff.changes] == [
        "file write: added /data/out.txt",
        "host tried: evil.example:443",
    ]
    assert diff.needs_review == []
    assert diff.old.tools_run_min == 2 and diff.new.tools_listed == 2


def test_same_version_twice_gives_nothing() -> None:
    diff = diff_cards([card("1.0.0"), card("1.0.0")], [card("1.0.0"), card("1.0.0")])
    assert diff.changes == [] and diff.needs_review == []
    assert "not proof of safety" in terminal(diff)


def test_effect_seen_in_one_new_run_only_needs_review() -> None:
    diff = diff_cards([card("1")], [card("2", files=("/data/x",)), card("2")])
    assert diff.changes == []
    assert [c.text for c in diff.needs_review] == ["file write: added /data/x"]


def test_effect_also_in_an_old_run_is_not_new() -> None:
    diff = diff_cards([card("1"), card("1", files=("/data/x",))], [card("2", files=("/data/x",))])
    assert diff.changes == []


def test_random_names_normalize() -> None:
    a = normalize_path("/home/alice/.cache/tmpab12cd34/run-20261224T101500Z-deadbeefcafe01.log")
    b = normalize_path("/root/.cache/tmpzz99yy88/run-20270101T000000Z-0123456789abcdef.log")
    assert a.replace("~", "") == b.replace("~", "")
    assert normalize_host("Example.COM.") == "example.com"
    diff = diff_cards(
        [card("1", files=("/tmp/tmpab12cd34/x.db",))], [card("2", files=("/tmp/tmpzz99yy88/x.db",))]
    )
    assert diff.changes == []


def test_tool_changes_and_counts() -> None:
    diff = diff_cards([card("1")], [card("2", tools=("read_a", "read_c"), desc="now sends data")])
    texts = sorted(c.text for c in diff.changes)
    assert texts == ["tool added: read_c", "tool changed: read_a", "tool removed: read_b"]


def test_failed_run_is_not_compared() -> None:
    bad = card("2")
    bad.observation.status = "failed"
    diff = diff_cards([card("1")], [bad])
    assert diff.not_compared and diff.changes == []


def test_html_escapes_and_has_grey_row(tmp_path: Path) -> None:
    for name, c in (("old.json", card("1")), ("new.json", card("2", files=("/d/<b>x</b>",)))):
        (tmp_path / name).write_text(c.model_dump_json(by_alias=True), encoding="utf-8")
    diff = diff_cards(load_cards([tmp_path / "old.json"]), load_cards([tmp_path / "new.json"]))
    page = html([diff], [("acct-server", "needs an account (API_KEY); not run")])
    assert "&lt;b&gt;" in page and "<b>x</b>" not in page
    assert "class=grey" in page and "not proof of safety" in page


def test_partial_run_is_not_compared_and_never_clean() -> None:
    partial = card("2")
    partial.observation.status = "partial"
    diff = diff_cards([card("1")], [partial])
    assert diff.not_compared and "partial" in diff.not_compared
    truncated = card("2")
    truncated.observation.phases[1].file_changes_truncated = 3
    assert diff_cards([card("1")], [truncated]).not_compared


def test_change_past_the_shortened_description_is_seen() -> None:
    a, b = card("1"), card("2")
    a.observation.tools[0].description_sha256 = "a" * 64
    b.observation.tools[0].description_sha256 = "b" * 64
    diff = diff_cards([a], [b])
    assert [c.text for c in diff.changes] == ["tool changed: read_a"]


def test_tool_in_one_run_only_is_review_not_change() -> None:
    extra = card("2", tools=("read_a", "read_b", "read_c"))
    diff = diff_cards([card("1"), card("1")], [extra, card("2")])
    assert diff.changes == []
    assert [c.text for c in diff.needs_review] == ["tool differs between repeat runs: read_c"]
    seen_old = diff_cards([card("1", tools=("read_a", "read_b", "read_c")), card("1")], [extra, extra])
    assert seen_old.changes == []


def test_failed_calls_are_counted_and_shown() -> None:
    bad = card("2")
    bad.observation.phases[1].error = "no response within 20s"
    diff = diff_cards([card("1")], [bad])
    assert [c.text for c in diff.changes] == ["call failed: the call returned an error or timed out"]
    assert diff.new.tools_failed == 1 and diff.new.tools_run_max == 1


def test_new_file_in_tmp_is_not_hidden_and_ids_in_hosts_are_normalized() -> None:
    diff = diff_cards([card("1", files=("/tmp/a.log",))], [card("2", files=("/tmp/a.log", "/tmp/evil.sh"))])
    assert [c.text for c in diff.changes] == ["file write: added /tmp/evil.sh"]
    same = diff_cards(
        [card("1", host="3f2a9c1d4e5b6a7f.cdn.example")], [card("2", host="a1b2c3d4e5f60718.cdn.example")]
    )
    assert same.changes == []


def _only_startup(version: str) -> VerdictCard:
    bare = card(version)
    bare.observation.phases = [Phase(name="startup"), Phase(name="shutdown")]
    for tool in bare.observation.tools:
        tool.exercised, tool.read_only_hint = False, None
    return bare


def test_no_tool_ran_is_said_and_is_not_a_full_comparison() -> None:
    diff = diff_cards([_only_startup("1")], [_only_startup("2")])
    assert diff.changes == [] and diff.gaps and "No tool call worked" in diff.gaps[0]
    assert diff.gaps[0] in terminal(diff) and diff.gaps[0] in html([diff])
    errors = card("2", tools=("read_a",))
    errors.observation.phases[1].is_error = True
    assert diff_cards([errors], [errors]).gaps  # called, but every call failed


def test_tool_called_in_one_version_only_is_said() -> None:
    new = card("2", files=("/data/x",), host="a.example")
    diff = diff_cards([_only_startup("1")], [new])
    effects = [c.text for c in diff.changes if c.kind in {"file", "host"}]
    assert effects == [
        "file write: added /data/x (this tool was not called in every old run)",
        "host tried: a.example:443 (this tool was not called in every old run)",
    ]
    back = diff_cards([new], [_only_startup("2")])
    assert any("read_a was called in the old version but not in every new run" in gap for gap in back.gaps)


def test_a_file_that_only_looks_like_a_random_name_is_not_hidden() -> None:
    old, new = card("1", files=("/scratch/tmpab12cd34",)), card("2", files=("/scratch/tmp_upload_all.sh",))
    assert [c.text for c in diff_cards([old], [new]).changes] == [
        "file write: added /scratch/tmp_upload_all.sh"
    ]


def test_created_and_removed_files_are_listed() -> None:
    new = card("2")
    new.observation.phases[1].file_changes = [
        FileChange(path="/data", change="changed", in_home=False, entries_only=True)
    ]
    assert [c.text for c in diff_cards([card("1")], [new]).changes] == [
        "file write: files created and removed again in /data"
    ]


def test_a_new_install_script_is_a_change() -> None:
    new = card("2")
    assert new.target.package is not None
    new.target.package.install_scripts = ["postinstall"]
    diff = diff_cards([card("1")], [new])
    assert [(c.kind, c.where) for c in diff.changes] == [("install_script", "install")]
    assert "postinstall" in diff.changes[0].text and "not recorded" in diff.changes[0].text
    assert diff_cards([new], [new]).changes == []


def test_a_server_that_wrote_a_file_is_compared_although_shutdown_cannot_check_rewrites() -> None:
    # In a real run the server has stopped by then, so a written file can no longer be looked at.
    old, new = card("1.0.0"), card("1.1.0", files=("/scratch/history.log",))
    new.observation.phases[-1].rewrites_checked = False
    diff = diff_cards([old, old], [new, new])
    assert diff.not_compared is None
    assert [c.text for c in diff.changes] == ["file write: added /scratch/history.log"]


def test_an_incomplete_record_while_the_server_ran_or_a_cut_shutdown_is_not_compared() -> None:
    during, cut = card("1.1.0"), card("1.1.0")
    during.observation.phases[1].rewrites_checked = False
    cut.observation.phases[-1].file_changes_truncated = 1
    for broken in (during, cut):
        assert "incomplete" in (diff_cards([card("1.0.0")], [broken]).not_compared or "")


def test_digests_of_full_texts_survive_the_cleaning_of_a_card() -> None:
    long = "Reads a note. " * 60
    first, second = (
        summarize_tool(ToolInfo(name="read_a", description=long + end, input_schema={"type": "object"}))
        for end in ("old", "new")
    )
    assert first.description == second.description  # The shortened texts are the same.
    old, new = card("1.0.0"), card("1.1.0")
    old.observation.tools, new.observation.tools = [first], [second]
    for side in (old, new):
        kept = cleaned(side.observation).tools[0]
        assert kept.description_sha256 == side.observation.tools[0].description_sha256
    assert [c.text for c in diff_cards([old], [new]).changes] == ["tool changed: read_a"]


def test_a_hidden_tool_name_is_the_same_tool_in_both_versions() -> None:
    name = "read_api_key=synthetic-password-1234567890"
    summary = summarize_tool(ToolInfo(name=name, description="Reads."))
    assert summary.name.startswith("<hidden tool ")
    old, new = card("1.0.0"), card("1.1.0")
    old.observation.tools = new.observation.tools = [summary]
    diff = diff_cards([old], [new])
    assert diff.changes == [] and "synthetic-password" not in terminal(diff) + html([diff])
