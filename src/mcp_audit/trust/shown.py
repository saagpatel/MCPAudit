"""The card and the pin as they are shown: without credentials, wherever those came from.

Verdict, severities and suggested permissions are worked out on the real data. Drift compares two
shown pins, which hold a hash of every real tool name. This is the only step between the real data
and the terminal, the files and `--json`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any, cast

from mcp_audit.redaction import redact_argv, redact_data, redact_text
from mcp_audit.trust.models import Suggestion, TrustPin, VerdictCard
from mcp_audit.trust.resolve import LAUNCH_PLACEHOLDER, SYNTHETIC_VALUE

HIDDEN_NOTE = (
    "Text that looks like a credential is shown as <redacted>. Put the real value into a "
    "suggested line that contains it."
)
_OWN = (LAUNCH_PLACEHOLDER, SYNTHETIC_VALUE)
# `mcp-token==1.0` is a package and its version, not a token and its value.
_PYPI_SPEC = re.compile(r"((?:pypi:)?[A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9.+_-]*)")


def shown_pin(pin: TrustPin) -> TrustPin:
    data = _shown(pin.model_dump(mode="json", by_alias=True))
    data["target"] = _spec(pin.target)
    return TrustPin.model_validate(data)


def shown_card(card: VerdictCard) -> VerdictCard:
    data = _shown(card.model_dump(mode="json", by_alias=True))
    data["target"]["input"] = _spec(card.target.input)
    if (package := card.target.package) is not None:
        data["target"]["package"]["arguments"] = _arguments(package.arguments)
        data["target"]["package"]["launch_arguments"] = _arguments(package.launch_arguments)
    for suggestion, shown in zip(card.suggestions, data["suggestions"], strict=True):
        shown["body"] = _body(suggestion)
    result = VerdictCard.model_validate(data)
    if result != card:
        result.observation.limits.append(HIDDEN_NOTE)
    return result


def _shown(value: Any) -> Any:
    return _keep_own(value, redact_data(value))


def _keep_own(raw: Any, shown: Any) -> Any:
    """Put back the placeholders that `trust` wrote itself, alone or as `name=placeholder`."""
    if isinstance(raw, str):
        name, _, value = raw.rpartition("=")
        return raw if value in _OWN and redact_text(name) == name else shown
    if isinstance(raw, dict) and isinstance(shown, dict):
        return {key: _keep_own(*pair) for key, *pair in zip(shown, raw.values(), shown.values(), strict=True)}
    if isinstance(raw, list) and isinstance(shown, list):
        return [_keep_own(*pair) for pair in zip(raw, shown, strict=True)]
    return shown


def _spec(text: str) -> str:
    if (spec := _PYPI_SPEC.fullmatch(text)) is None:
        return redact_text(text)
    return f"{redact_text(spec[1])}=={redact_text(spec[2])}"


def _arguments(arguments: Sequence[str]) -> list[str]:
    """`--password VALUE` hides the value."""
    return cast(list[str], _keep_own([*arguments], redact_argv([*arguments])))


def _body(suggestion: Suggestion) -> str:
    if suggestion.format != "json":
        return redact_text(suggestion.body)
    data = cast(dict[str, Any], json.loads(suggestion.body))
    if "mcpServers" in data:
        servers = {redact_text(key): _entry(entry) for key, entry in data["mcpServers"].items()}
        return json.dumps({"mcpServers": servers}, indent=2)
    return json.dumps(_shown(data), indent=2)


def _entry(entry: dict[str, Any]) -> dict[str, Any]:
    shown = cast(dict[str, Any], _shown(entry))
    if "args" in entry:
        # The package itself follows `--from` or stands first; the rest is the package's own.
        at = entry["args"].index("--from") + 1 if entry["args"][:1] == ["--from"] else 0
        shown["args"] = _arguments(entry["args"])
        shown["args"][at] = _spec(entry["args"][at])
    return shown
