"""Regression coverage for the MCP SDK 2 public surfaces MCPAudit uses."""

from __future__ import annotations

import json

import pytest
from mcp.types import Prompt, PromptArgument, Resource, Tool, ToolAnnotations

from mcp_audit.connector import ServerConnector
from mcp_audit.server import _build_mcp_server
from tests.conftest import make_server_config


def test_tool_wire_types_use_snake_case_fields() -> None:
    tool = Tool(
        name="read_file",
        description="Read a file.",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    converted = ServerConnector._convert_tool(tool)
    assert converted.name == "read_file"
    assert converted.input_schema == {"type": "object", "properties": {"path": {"type": "string"}}}
    assert converted.annotations is not None
    assert converted.annotations.read_only_hint is True
    assert converted.annotations.destructive_hint is False


def test_prompt_and_resource_wire_types_use_snake_case_fields() -> None:
    prompt = Prompt(
        name="summarize_file",
        description="Summarize a file.",
        arguments=[PromptArgument(name="path", required=True)],
    )
    resource = Resource(
        uri="file:///tmp/example.txt",
        name="example",
        description="Example file.",
        mime_type="text/plain",
    )
    converted_prompt = ServerConnector._convert_prompt(prompt)
    converted_resource = ServerConnector._convert_resource(resource)
    assert converted_prompt.arguments == ["path"]
    assert converted_resource.uri == "file:///tmp/example.txt"
    assert converted_resource.mime_type == "text/plain"


@pytest.mark.anyio
async def test_audit_tool_result_preserves_structured_result_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "mcp_audit.server.discover_all_configs",
        lambda clients: [make_server_config(name="a")],
    )
    result = await _build_mcp_server().call_tool("list_discovered_servers", {})

    assert result.is_error is False
    assert isinstance(result.structured_content, dict)
    assert json.loads(result.structured_content["result"]) == [
        {"name": "a", "client": "claude_code", "transport": "stdio"}
    ]


@pytest.mark.anyio
async def test_skip_connect_still_does_not_construct_client(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_client(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("skip-connect must not construct mcp.Client")

    monkeypatch.setattr("mcp_audit.connector.Client", fail_client)
    audit = ServerConnector().skip_connect_audit(make_server_config(name="local", command="python"))
    assert audit.connection_status == "skipped"
