"""Literal, control-free text for human-facing output."""

from __future__ import annotations

import logging
import re
import traceback
from collections.abc import Iterator

from rich.text import Text

from mcp_audit.normalize import render_invisibles

_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_INTRODUCER = re.compile("[\x1b\x9b\x9d]")


def strip_controls(value: str) -> str:
    """Remove escape sequences and C0/C1 controls, preserving tabs and newlines.

    Each escape sequence is consumed once, including unterminated CSI/OSC
    sequences, so adversarial input cannot cause regex backtracking.
    """
    return "".join(value[start:end] for start, end in control_free_spans(value))


def control_free_spans(value: str) -> Iterator[tuple[int, int]]:
    """Retained raw ranges for control stripping, also used by redaction mapping."""

    def retain(start: int, end: int) -> Iterator[tuple[int, int]]:
        for control in _CONTROLS.finditer(value, start, end):
            if start < control.start():
                yield start, control.start()
            start = control.end()
        if start < end:
            yield start, end

    start = 0
    for escape, end in escape_spans(value):
        yield from retain(start, escape)
        start = end
    yield from retain(start, len(value))


def escape_spans(value: str) -> Iterator[tuple[int, int]]:
    """Complete escape ranges, including unterminated sequences, consumed once."""
    start = 0
    length = len(value)
    # 7-bit (ESC [ / ESC ]) and 8-bit C1 (CSI U+009B / OSC U+009D) introducers.
    while (match := _INTRODUCER.search(value, start)) is not None:
        escape = match.start()
        end = escape + 1
        kind = value[escape]
        if kind == "\x1b" and end < length:
            kind = {"[": "\x9b", "]": "\x9d"}.get(value[end], "")
            end += 1
        if kind == "\x9b":
            while end < length and "\x20" <= value[end] <= "\x3f":
                end += 1
            if end < length and "\x40" <= value[end] <= "\x7e":
                end += 1
        elif kind == "\x9d":
            while end < length:
                if value[end] in "\x07\x9c":
                    end += 1
                    break
                if value.startswith("\x1b\\", end):
                    end += 2
                    break
                end += 1
        yield escape, end
        start = end


def terminal_safe(value: str) -> Text:
    """Return text that Rich will display literally, never as markup."""
    text = render_invisibles(strip_controls(value))
    # JSON can hold half of a surrogate pair, which no terminal encoding can write.
    return Text(text.encode("utf-8", "backslashreplace").decode())


class TerminalSafeLogFilter(logging.Filter):
    """Sanitize diagnostic records before any terminal handler formats them."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = strip_controls(record.getMessage())
        record.args = ()
        if record.exc_info is not None:
            record.exc_text = strip_controls("".join(traceback.format_exception(*record.exc_info)))
            record.exc_info = None
        elif record.exc_text is not None:
            record.exc_text = strip_controls(record.exc_text)
        if record.stack_info is not None:
            record.stack_info = strip_controls(record.stack_info)
        return True
