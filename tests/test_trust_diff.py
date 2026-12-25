"""Trust diff: a pure comparison of saved cards. No containers."""

from __future__ import annotations

from pathlib import Path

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
