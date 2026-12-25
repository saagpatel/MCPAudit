"""The committed Claude Code limits: a short guard rail, not a wall."""

import json
from pathlib import Path

SETTINGS = Path(__file__).resolve().parents[1] / ".claude" / "settings.json"
PERMISSIONS = json.loads(SETTINGS.read_text(encoding="utf-8"))["permissions"]


def rules(tool: str) -> list[str]:
    return [rule for rule in PERMISSIONS["deny"] if rule.startswith(tool)]


def test_only_deny_rules_since_cloud_sessions_ignore_the_rest() -> None:
    assert list(PERMISSIONS) == ["deny"]


def test_exactly_the_commands_that_change_a_release_are_refused() -> None:
    # Spelled out, closing ` *` included: without it a rule covers no arguments, and a
    # wider one such as `Bash(*)` would stop normal work.
    assert rules("Bash") == [
        "Bash(gh release create *)",
        "Bash(gh release edit *)",
        "Bash(gh release upload *)",
        "Bash(gh release delete *)",
        "Bash(gh release delete-asset *)",
    ]


def test_exactly_the_key_files_are_closed_and_the_example_stays_open() -> None:
    # The order counts: the exception only works after the rules it is taken from.
    assert rules("Read") == [
        "Read(**/.env)",
        "Read(**/.env.*)",
        "Read(!**/.env.example)",
        "Read(**/*.pem)",
        "Read(**/*.key)",
        "Read(**/*.p8)",
        "Read(**/*.p12)",
        "Read(~/.ssh/**)",
    ]


def test_the_rest_refuses_whole_notion_servers() -> None:
    assert rules("mcp__") == ["mcp__notion", "mcp__claude_ai_Notion", "mcp__plugin_Notion_notion"]
    assert len(PERMISSIONS["deny"]) == len(rules("Bash")) + len(rules("Read")) + len(rules("mcp__"))
