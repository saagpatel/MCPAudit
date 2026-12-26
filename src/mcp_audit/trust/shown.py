"""The one place that decides what text from outside a card, a pin or a message may show.

Names, versions, descriptions and paths come from the server, a registry or the container
client. Where a fixed sentence will do, the callers use one and never pass the original on.
"""

from __future__ import annotations

import logging
import os
import re
import unicodedata
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from hashlib import sha256
from itertools import accumulate
from typing import Any, Literal, TypeVar
from urllib.parse import quote

from pydantic import BaseModel

from mcp_audit.normalize import normalize_text
from mcp_audit.redaction import redact_argv, redact_text
from mcp_audit.terminal_text import strip_controls

M = TypeVar("M", bound=BaseModel)
MAX_NAME = 128
HIDDEN_ARGUMENTS = "<hidden arguments>"


def without_credentials(text: str) -> str:
    """Text without credentials and control characters. Enough for a path inside a container."""
    text = text.encode("utf-8", "replace").decode()  # Half a character fits into no output.
    return strip_controls(redact_text(text))


def shown(text: str) -> str:
    """Text without credentials, control characters or the path of your home folder.

    Call it on a whole text and cut afterwards: a part can lack the label of a credential.
    """
    # Colors go before the path is looked for: one could stand inside it.
    text = without_credentials(text)
    home = os.path.expanduser("~").rstrip("/\\")
    if home not in {"", "~"}:
        # Inside an address the path is encoded, with or without its slashes.
        paths = {unicodedata.normalize(f, path) for path in (home, os.path.realpath(home)) for f in _FORMS}
        text = _path_pattern(form for path in paths for form in _spellings(path)).sub("~", text)
        # An invisible or look-alike character can stand inside the path, too.
        plain = [] if text.isascii() else [normalize_text(char) for char in text]
        ends = list(accumulate(map(len, plain)))
        for match in reversed([*_path_pattern(map(_fold, paths)).finditer("".join(plain))]):
            start, end = bisect_right(ends, match.start()), bisect_left(ends, match.end()) + 1
            text = f"{text[:start]}~{text[end:]}"
    return text


_FORMS: tuple[Literal["NFC", "NFD"], ...] = ("NFC", "NFD")


def _fold(text: str) -> str:
    return "".join(map(normalize_text, text))


def _path_pattern(paths: Iterable[str]) -> re.Pattern[str]:
    longest_first = sorted(set(paths), key=len, reverse=True)
    return re.compile(rf"(?:{'|'.join(map(re.escape, longest_first))})(?![\w-])", re.IGNORECASE)


def _spellings(path: str) -> tuple[str, ...]:
    return path, quote(path), quote(path, safe="")


def shown_name(kind: str, name: str) -> str:
    """The name if all of it can be shown, otherwise a label that is the same in every run.

    The label is long enough that a server cannot give two tools the same one.
    """
    if shown(name) == name and name.isprintable() and len(name) <= MAX_NAME and not name.startswith("<"):
        return name
    return f"<hidden {kind} {sha256(name.encode('utf-8', 'replace')).hexdigest()[:32]}>"


def shown_arguments(arguments: list[str], fill: str) -> list[str]:
    """The arguments if all can be shown, apart from our own placeholder, which may follow --token."""
    checked = zip(arguments, redact_argv(list(arguments)), strict=True)
    if all(old == fill or old == new == shown(old) for old, new in checked):
        return arguments
    return [HIDDEN_ARGUMENTS]


def cleaned(model: M) -> M:
    """A copy in which every text is shown(). Everything a card says is derived from such copies."""
    return type(model).model_validate(_clean(model.model_dump()))


def _clean(value: Any) -> Any:
    if isinstance(value, str):
        return shown(value)
    if isinstance(value, dict):
        # The only field called path is one inside the container; "~" would be your home there.
        return {
            _clean(key): without_credentials(item) if key == "path" else _clean(item)
            for key, item in value.items()
        }
    return [_clean(item) for item in value] if isinstance(value, list) else value


_log_switches: list[int] = []


@contextmanager
def without_logs() -> Iterator[None]:
    """The SDK and its HTTP client log raw server text and addresses; the card says what matters.

    This switch comes before every handler, on whichever logger it sits. Of overlapping runs the
    last one to end restores what the first one found.
    """
    _log_switches.append(logging.root.manager.disable)
    logging.disable(logging.CRITICAL)
    try:
        yield
    finally:
        logging.disable(_log_switches.pop())
