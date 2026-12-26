"""Render a trust diff for the terminal and as one small HTML page."""

from __future__ import annotations

from html import escape

from mcp_audit.terminal_text import strip_controls
from mcp_audit.trust.diff import TrustDiff
from mcp_audit.trust.render import _CSS

REVIEW_NOTE = (
    "These effects differed between repeat runs of the same version, so they are not reported as "
    "changes. Look at them yourself."
)


def _t(value: object) -> str:
    return strip_controls(str(value))


def _heading(diff: TrustDiff) -> str:
    return f"{_t(diff.target)}: {_t(diff.old_version or '?')} to {_t(diff.new_version or '?')}"


def terminal(diff: TrustDiff) -> str:
    lines = [f"Trust diff: {_heading(diff)}", f"  old  {diff.old.label()}", f"  new  {diff.new.label()}", ""]
    if diff.not_compared:
        lines += [_t(diff.not_compared), ""]
    else:
        lines.append("Changes")
        lines += [f"  {_t(c.where)}: {_t(c.text)}" for c in diff.changes] or ["  none"]
        if diff.needs_review:
            lines += ["", "Needs review", f"  {REVIEW_NOTE}"]
            lines += [f"  {_t(c.where)}: {_t(c.text)}" for c in diff.needs_review]
        if diff.gaps:
            lines += ["", "Not looked at", *(f"  {_t(gap)}" for gap in diff.gaps)]
        lines.append("")
    lines.append(diff.note)
    return "\n".join(lines)


def _section(diff: TrustDiff) -> str:
    out = [f"<h2>{escape(_heading(diff))}</h2>"]
    out.append(f"<p class=note>old: {escape(diff.old.label())}<br>new: {escape(diff.new.label())}</p>")
    if diff.not_compared:
        return "\n".join(out + [f"<p>{escape(_t(diff.not_compared))}</p>"])
    rows = "".join(
        f"<tr><td><code>{escape(_t(c.where))}</code></td><td>{escape(_t(c.text))}</td></tr>"
        for c in diff.changes
    )
    out.append(f"<div class=wrap><table>{rows}</table></div>" if rows else "<p>No new effects.</p>")
    if diff.needs_review:
        review = "".join(
            f"<tr><td><code>{escape(_t(c.where))}</code></td><td>{escape(_t(c.text))}</td></tr>"
            for c in diff.needs_review
        )
        out.append(f"<h3>Needs review</h3><p class=note>{escape(REVIEW_NOTE)}</p><table>{review}</table>")
    if diff.gaps:
        items = "".join(f"<li>{escape(_t(gap))}</li>" for gap in diff.gaps)
        out.append(f"<h3>Not looked at</h3><ul>{items}</ul>")
    return "\n".join(out)


_GREY = "<style>.grey{color:var(--muted);background:var(--code);padding:8px 12px;border-radius:8px}</style>"


def html(diffs: list[TrustDiff], skipped: list[tuple[str, str]] | None = None) -> str:
    """One page for one or many servers. A skipped server is a grey row with its reason."""
    body = [_section(d) for d in diffs]
    body += [
        f"<p class=grey><b>{escape(_t(name))}</b>: not run. {escape(_t(reason))}</p>"
        for name, reason in skipped or []
    ]
    note = diffs[0].note if diffs else "A clean result is not proof of safety."
    return (
        "<!doctype html><html lang=en><head><meta charset=utf-8>"
        '<meta name=viewport content="width=device-width,initial-scale=1">'
        f"<title>Trust diff</title><style>{_CSS}</style>{_GREY}</head><body><main>"
        "<h1>What the update changed</h1>"
        f'<div class="verdict v-review"><b>{escape(note)}</b></div>'
        + "\n".join(body)
        + "<p class=note>Experimental. File reads are not recorded; only tools declared read-only "
        "(plus any --safe-tool) can run, with made-up inputs.</p></main></body></html>"
    )
