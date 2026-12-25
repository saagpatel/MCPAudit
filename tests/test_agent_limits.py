"""The committed Claude Code limits: a short guard rail, not a wall."""

import json
import re
from pathlib import Path

import pytest

SETTINGS = Path(__file__).resolve().parents[1] / ".claude" / "settings.json"
PERMISSIONS = json.loads(SETTINGS.read_text(encoding="utf-8"))["permissions"]
COMMANDS = [rule[len("Bash(") : -1] for rule in PERMISSIONS["deny"] if rule.startswith("Bash(")]


def refused(command: str) -> bool:
    """Claude Code's matching for a pattern whose only wildcard is its closing ` *`."""
    return any(re.fullmatch(re.escape(rule.removesuffix(" *")) + r"( .*)?", command) for rule in COMMANDS)


def test_only_deny_rules_since_cloud_sessions_ignore_the_rest() -> None:
    assert list(PERMISSIONS) == ["deny"]


@pytest.mark.parametrize(
    "command",
    [
        "gh release create v1",
        "gh release edit v1 --draft=false",
        "gh release upload v1 dist/a.whl",
        "gh release delete v1",
        "gh release delete-asset v1 a.whl",
    ],
)
def test_release_changes_are_refused(command: str) -> None:
    assert refused(command)


@pytest.mark.parametrize("command", ["gh release view v1", "gh release list", "git status", "make check"])
def test_normal_work_stays_open(command: str) -> None:
    assert not refused(command)
