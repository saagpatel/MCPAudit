"""Trust diff: a pure comparison of saved cards. No containers."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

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
from mcp_audit.trust.verdict import build_card

Edit = Callable[[Observation], None]


def card(
    version: str,
    *,
    files: tuple[str, ...] = (),
    host: str | None = None,
    tools: tuple[str, ...] = ("read_a", "read_b"),
    desc: str = "reads",
    edit: Edit = lambda _: None,
) -> VerdictCard:
    """The card of a whole run, unless `edit` takes something away before it is judged."""
    resolution = Resolution(
        input="npm:demo",
        kind="npm",
        server_name="demo",
        package=PackageRef(registry_type="npm", identifier="demo", version=version),
    )
    net = [NetworkEvent(kind="tcp", host=host, port=443, sni=host)] if host else []
    changes = [FileChange(path=p, change="added", in_home=False) for p in files]
    calls = [Phase(name=f"tool:{t}", tool=t, is_error=False, rewrites_checked=True) for t in tools]
    calls[0].file_changes, calls[0].network = changes, net
    obs = Observation(
        mode="container",
        status="complete",
        tools_listed=True,
        tools=[ToolSummary(name=t, description=desc, read_only_hint=True, exercised=True) for t in tools],
        # The server has stopped by the shutdown record, so rewrites are never checked there.
        phases=[Phase(name="startup", rewrites_checked=True), *calls, Phase(name="shutdown")],
        proof={"isolation": "", "running": "", "recording": "", "clean-up": ""},
    )
    edit(obs)
    return build_card(resolution, obs, [], None)


def _changes(old: VerdictCard, new: VerdictCard) -> list[str]:
    diff = diff_cards([old], [new])
    assert diff.not_compared is None
    return [change.text for change in diff.changes]


def test_one_file_and_one_host_give_exactly_two_lines() -> None:
    new = [
        card("1.1.0", files=("/data/out.txt",), host="Evil.Example."),
        card("1.1.0", files=("/data/out.txt",), host="evil.example"),
    ]
    diff = diff_cards([card("1.0.0"), card("1.0.0")], new)
    assert [c.text for c in diff.changes] == [
        "file write: added /data/out.txt",
        "host tried: evil.example:443",
    ]
    assert diff.needs_review == []
    assert diff.old.tools_run_min == 2 and diff.new.tools_listed == 2


def test_same_version_twice_gives_nothing() -> None:
    diff = diff_cards([card("1.0.0"), card("1.0.0")], [card("1.0.0"), card("1.0.0")])
    assert (diff.changes, diff.needs_review, diff.gaps, diff.not_compared) == ([], [], [], None)
    assert "not proof of safety" in terminal(diff)


def test_an_effect_is_a_change_only_if_every_new_run_and_no_old_run_has_it() -> None:
    plain, wrote = card("1"), card("2", files=("/data/x",))
    once = diff_cards([plain], [wrote, card("2")])
    assert once.changes == []
    assert [c.text for c in once.needs_review] == ["file write: added /data/x"]
    assert diff_cards([plain, card("1", files=("/data/x",))], [wrote]).changes == []


def test_random_names_normalize() -> None:
    a = normalize_path("/home/alice/.cache/tmpab12cd34/run-20261224T101500Z-deadbeefcafe01.log")
    b = normalize_path("/root/.cache/tmpzz99yy88/run-20270101T000000Z-0123456789abcdef.log")
    assert a.replace("~", "") == b.replace("~", "")
    assert normalize_host("Example.COM.") == "example.com"
    old = card("1", files=("/tmp/tmpab12cd34/x.db",), host="3f2a9c1d4e5b6a7f.cdn.example")
    new = card("2", files=("/tmp/tmpzz99yy88/x.db",), host="a1b2c3d4e5f60718.cdn.example")
    assert _changes(old, new) == []
    # npm writes the time with underscores and three digits after the seconds.
    logs = [f"/scratch/.npm/_logs/2026-12-{t}-debug-0.log" for t in ("25T17_01_02_345Z", "26T03_44_10_007Z")]
    assert normalize_path(logs[0]) == normalize_path(logs[1])


@pytest.mark.parametrize("name", ["/tmp/evil.sh", "/scratch/tmp_upload_all.sh"])
def test_a_chosen_name_in_a_temporary_place_is_not_hidden(name: str) -> None:
    old = card("1", files=("/scratch/tmpab12cd34",))
    assert _changes(old, card("2", files=("/scratch/tmpab12cd34", name))) == [f"file write: added {name}"]


def test_tool_changes_and_counts() -> None:
    new = card("2", tools=("read_a", "read_c"), desc="now sends data")
    assert sorted(_changes(card("1"), new)) == [
        "tool added: read_c",
        "tool changed: read_a",
        "tool removed: read_b",
    ]


def test_tool_in_one_run_only_is_review_not_change() -> None:
    three = ("read_a", "read_b", "read_c")
    diff = diff_cards([card("1"), card("1")], [card("2", tools=three), card("2")])
    assert diff.changes == []
    assert [c.text for c in diff.needs_review] == ["tool differs between repeat runs: read_c"]


def _unlisted(obs: Observation) -> None:
    obs.tools_listed = False


def _broke_off(obs: Observation) -> None:
    obs.status = "partial"


def _recorder_lost(obs: Observation) -> None:
    obs.proof["recording"] = "The network recorder's log misses a line."


def _silent(obs: Observation) -> None:
    obs.phases[1].is_error = None


def _unchecked(obs: Observation) -> None:
    obs.phases[1].rewrites_checked = False


def _many_files(obs: Observation) -> None:
    # Whole when it was judged; the finished card keeps only the first ones.
    obs.phases[1].file_changes = [
        FileChange(path=f"/data/{n}", change="added", in_home=False) for n in range(201)
    ]


@pytest.mark.parametrize(
    ("edit", "reason"),
    [
        (_unlisted, "not soundly listed"),
        (_broke_off, "session ended before"),
        (_recorder_lost, "log misses a line"),
        (_silent, "no usable answer: read_a"),
        (_unchecked, "could not all be checked"),
        (_many_files, "leaves out some of its file changes"),
    ],
)
def test_a_run_that_is_not_whole_is_never_compared(edit: Edit, reason: str) -> None:
    for old, new in ((card("1"), card("2", edit=edit)), (card("1", edit=edit), card("2"))):
        diff = diff_cards([old], [new])
        assert reason in (diff.not_compared or "") and diff.changes == []
        assert reason in terminal(diff) and reason in html([diff])


def test_failed_calls_are_counted_and_shown() -> None:
    def fail(obs: Observation) -> None:
        obs.phases[1].is_error, obs.tools[0].exercised = True, False  # As a real run does.

    old, failed = card("1"), card("2", edit=fail)
    diff = diff_cards([old], [failed])
    assert [c.text for c in diff.changes] == ["call failed: the call returned an error"]
    assert (diff.new.tools_failed, diff.new.tools_run_max, diff.gaps) == (1, 1, [])
    assert "1 of 2 tools ran, 1 call(s) failed" in terminal(diff_cards([failed], [failed]))
    # It was called before, only without success, so its first file is a plain change.
    assert _changes(failed, card("2", files=("/data/x",))) == ["file write: added /data/x"]


def _only_startup(obs: Observation) -> None:
    obs.phases = [obs.phases[0], obs.phases[-1]]
    for tool in obs.tools:
        tool.exercised, tool.read_only_hint = False, None


def test_no_tool_ran_is_said_and_is_not_a_full_comparison() -> None:
    diff = diff_cards([card("1", edit=_only_startup)], [card("2", edit=_only_startup)])
    assert diff.changes == [] and "No tool call worked" in diff.gaps[0]
    assert diff.gaps[0] in terminal(diff) and diff.gaps[0] in html([diff])


def test_tool_called_in_one_version_only_is_said() -> None:
    new = card("2", files=("/data/x",), host="a.example")
    diff = diff_cards([card("1", edit=_only_startup)], [new])
    assert [c.text for c in diff.changes if c.kind in {"file", "host"}] == [
        "file write: added /data/x (this tool was not called in every old run)",
        "host tried: a.example:443 (this tool was not called in every old run)",
    ]
    back = diff_cards([new], [card("2", edit=_only_startup)])
    assert any("read_a was called in the old version but not in every new run" in gap for gap in back.gaps)


def test_effects_outside_a_call_name_their_part_of_the_run() -> None:
    def late(obs: Observation) -> None:
        event = NetworkEvent(kind="tcp", host="a.example", port=443)
        obs.phases.append(Phase(name="the rest of the run", network=[event], rewrites_checked=True))

    diff = diff_cards([card("1")], [card("2", edit=late)])
    assert [(c.where, c.text) for c in diff.changes] == [("the rest of the run", "host tried: a.example:443")]


def test_created_and_removed_files_are_listed() -> None:
    def scratch(obs: Observation) -> None:
        obs.phases[1].file_changes = [
            FileChange(path="/data", change="changed", in_home=False, entries_only=True)
        ]

    assert _changes(card("1"), card("2", edit=scratch)) == [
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


LONG = "Reads a note. " * 60


@pytest.mark.parametrize(
    "changed",
    [{"description": LONG + "new"}, {"title": "Other"}, {"output_schema": {"type": "object"}}],
)
def test_every_part_of_a_definition_counts_also_what_the_card_does_not_show(
    changed: dict[str, object],
) -> None:
    before = {"name": "read_a", "description": LONG + "old", "input_schema": {"type": "object"}}
    cards = []
    for definition in (before, before | changed):
        summary = summarize_tool(ToolInfo.model_validate(definition))

        def use(obs: Observation, summary: ToolSummary = summary) -> None:
            obs.tools = [summary]

        cards.append(card("1", tools=("read_a",), edit=use))
    assert cards[0].observation.tools[0].description == cards[1].observation.tools[0].description
    assert _changes(*cards) == ["tool changed: read_a"]


def test_a_hidden_tool_name_is_the_same_tool_in_both_versions() -> None:
    summary = summarize_tool(
        ToolInfo(name="read_api_key=synthetic-password-1234567890", description="Reads.")
    )
    assert summary.name.startswith("<hidden tool ")
    runs = [card(version, tools=(summary.name,)) for version in ("1", "2")]
    diff = diff_cards(runs[:1], runs[1:])
    assert diff.changes == [] and "synthetic-password" not in terminal(diff) + html([diff])


def test_html_escapes_and_has_grey_row(tmp_path: Path) -> None:
    for name, c in (("old.json", card("1")), ("new.json", card("2", files=("/d/<b>x</b>",)))):
        (tmp_path / name).write_text(c.model_dump_json(by_alias=True), encoding="utf-8")
    diff = diff_cards(load_cards([tmp_path / "old.json"]), load_cards([tmp_path / "new.json"]))
    page = html([diff], [("acct-server", "needs an account (API_KEY); not run")])
    assert "&lt;b&gt;" in page and "<b>x</b>" not in page
    assert "class=grey" in page and "not proof of safety" in page
