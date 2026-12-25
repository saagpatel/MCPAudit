"""The card and the pin as they are shown: without credentials, wherever those came from.

Everything is judged on the real data first. This is the only step between that and the terminal,
the files and `--json`, so a hidden name can never change a verdict or a suggested permission.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any, cast

from mcp_audit.redaction import redact_argv, redact_data, redact_text
from mcp_audit.trust.models import Suggestion, TrustPin, VerdictCard
from mcp_audit.trust.resolve import LAUNCH_PLACEHOLDER, SYNTHETIC_VALUE

HIDDEN_NOTE = (
    "Text that looks like a credential is shown as <redacted>. Put the real value into a "
    "suggested line that contains it."
)


def shown_pin(pin: TrustPin) -> TrustPin:
    return TrustPin.model_validate(redact_data(pin.model_dump(mode="json", by_alias=True)))


def shown_card(card: VerdictCard) -> VerdictCard:
    data = redact_data(card.model_dump(mode="json", by_alias=True))
    if (package := card.target.package) is not None:
        data["target"]["package"]["arguments"] = _arguments(package.arguments)
        data["target"]["package"]["launch_arguments"] = _arguments(package.launch_arguments)
    for suggestion, shown in zip(card.suggestions, data["suggestions"], strict=True):
        shown["body"] = _body(suggestion)
    result = VerdictCard.model_validate(data)
    if result != card:
        result.observation.limits.append(HIDDEN_NOTE)
    return result


def _arguments(arguments: Sequence[str]) -> list[str]:
    """`--password VALUE` hides the value, unless it is a placeholder `trust` wrote itself."""
    return [
        raw if raw in {LAUNCH_PLACEHOLDER, SYNTHETIC_VALUE} else str(shown)
        for raw, shown in zip(arguments, redact_argv([*arguments]), strict=True)
    ]


def _body(suggestion: Suggestion) -> str:
    if suggestion.format != "json":
        return redact_text(suggestion.body)
    data = cast(dict[str, Any], json.loads(suggestion.body))
    if "mcpServers" in data:
        servers = {redact_text(key): _entry(entry) for key, entry in data["mcpServers"].items()}
        return json.dumps({"mcpServers": servers}, indent=2)
    return json.dumps(redact_data(data), indent=2)


def _entry(entry: dict[str, Any]) -> dict[str, Any]:
    shown = cast(dict[str, Any], redact_data(entry))
    if "args" in entry:
        shown["args"] = _arguments(entry["args"])
    if "env" in entry:
        # Only names come from the package; every value is this placeholder.
        shown["env"] = dict.fromkeys(shown["env"], LAUNCH_PLACEHOLDER)
    return shown
