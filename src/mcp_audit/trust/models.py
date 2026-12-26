"""Data shapes for Trust Before Connect: resolution, observation, and the verdict card."""

from __future__ import annotations

import json
from hashlib import sha256
from typing import Literal

from pydantic import BaseModel, Field, model_validator

TargetKind = Literal["registry", "npm", "pypi", "url", "local"]
CheckStatus = Literal["pass", "warn", "fail", "unknown", "info"]
Severity = Literal["high", "medium", "low", "info"]
Verdict = Literal["no_mismatches_observed", "review", "do_not_install", "incomplete"]
ObservationMode = Literal["container", "outside", "none"]
Proof = Literal["isolation", "running", "recording", "clean-up"]
ObservationStatus = Literal["complete", "partial", "failed", "skipped"]


class Check(BaseModel):
    """One resolver check on server.json, its namespace, or the package behind it."""

    id: str
    status: CheckStatus
    summary: str


class EnvVar(BaseModel):
    """A declared environment variable. Only the key name is ever recorded."""

    name: str
    required: bool = False
    secret: bool = False
    has_default: bool = False
    description: str | None = None


class PackageRef(BaseModel):
    registry_type: Literal["npm", "pypi", "oci", "other", "local"]
    identifier: str
    version: str | None = None
    transport: str | None = None
    runtime_hint: str | None = None
    env: list[EnvVar] = Field(default_factory=list)
    arguments: list[str] = Field(default_factory=list)
    launch_arguments: list[str] = Field(default_factory=list)
    install_scripts: list[str] = Field(default_factory=list)
    # Where a `local:` project is copied from. Never written to cards or pins.
    local_path: str | None = Field(default=None, exclude=True, repr=False)


class RemoteRef(BaseModel):
    type: str
    url: str


class Resolution(BaseModel):
    """What the target is and what its published metadata claims."""

    input: str
    kind: TargetKind
    # Both from the checked target alone: the same in every run, whatever a registry answers.
    target_sha256: str = ""
    client_key: str = "server"
    server_name: str | None = None
    registry_listed: bool | None = None
    registry_status: str | None = None
    server_version: str | None = None
    title: str | None = None
    description: str | None = None
    repository_url: str | None = None
    package: PackageRef | None = None
    remote: RemoteRef | None = None
    checks: list[Check] = Field(default_factory=list)


class FileChange(BaseModel):
    path: str
    change: Literal["added", "changed", "deleted"]
    in_home: bool
    # A directory whose entries changed again with no lasting child change:
    # temporary or lock files were created and removed during the phase.
    entries_only: bool = False
    link: bool = False


class NetworkEvent(BaseModel):
    """One attempt the sinkhole recorded. Never a request path, header, or body."""

    kind: Literal["dns", "tcp", "udp"]
    host: str | None = None
    ip: str | None = None
    port: int | None = None
    sni: str | None = None
    http_method: str | None = None
    http_host: str | None = None
    qtype: int | None = None

    def label(self) -> str:
        if self.kind == "dns":
            return f"DNS lookup {self.host or 'unknown'}"
        if self.kind == "udp":
            return "UDP datagram (destination not recorded)"
        host = self.sni or self.http_host or self.host or self.ip or "unknown"
        via = " (TLS)" if self.sni else f" (HTTP {self.http_method})" if self.http_method else ""
        return f"TCP connect {host}:{self.port}{via}"


class Phase(BaseModel):
    """Effects observed during one stretch of the session (startup, one tool call, shutdown)."""

    name: str
    tool: str | None = None
    is_error: bool | None = None
    error: str | None = None
    file_changes: list[FileChange] = Field(default_factory=list)
    # Beyond the recorder's limit, or, on a finished card, also left out after everything was judged.
    file_changes_truncated: int = 0
    network: list[NetworkEvent] = Field(default_factory=list)
    rewrites_checked: bool = False
    gaps: list[str] = Field(default_factory=list)  # What could not be read; the rest stays.


class ToolSummary(BaseModel):
    name: str
    description: str | None = None
    read_only_hint: bool | None = None
    destructive_hint: bool | None = None
    open_world_hint: bool | None = None
    inferred: list[str] = Field(default_factory=list)
    injection: list[str] = Field(default_factory=list)
    exercised: bool = False
    skip_reason: str | None = None
    # Of the whole definition as listed, so that a comparison of two cards sees every change.
    definition_sha256: str | None = None


class Observation(BaseModel):
    mode: ObservationMode
    status: ObservationStatus
    error: str | None = None
    runtime: str | None = None
    image: str | None = None
    network_policy: str | None = None
    protocol_version: str | None = None
    protocol_era: str | None = None
    server_info: dict[str, str] | None = None
    tools: list[ToolSummary] = Field(default_factory=list)
    tools_listed: bool = False
    # The address was refused, before connecting or later. What was seen until then stays as evidence.
    refused: bool = False
    prompts: list[str] = Field(default_factory=list)
    resources: int | None = None
    phases: list[Phase] = Field(default_factory=list)
    # What had to be confirmed: "" once it was, else what was wrong. Absent means never confirmed.
    proof: dict[Proof, str] = Field(default_factory=dict)
    # What keeps this from being a whole observation. Only verdict.settle() writes it, and every
    # reassuring sentence, rule and verdict depends on it being empty.
    missing: list[str] = Field(default_factory=list)
    synthetic_env: list[str] = Field(default_factory=list)
    sandbox: list[str] = Field(default_factory=list)
    limits: list[str] = Field(default_factory=list)


class Mismatch(BaseModel):
    severity: Severity
    summary: str
    tool: str | None = None
    rule: str


class Suggestion(BaseModel):
    title: str
    format: Literal["json", "text"]
    body: str
    note: str | None = None


class VerdictCard(BaseModel):
    schema_: Literal["mcp-audit.trust-card/2"] = Field(default="mcp-audit.trust-card/2", alias="schema")
    generated_at: str
    mcp_audit_version: str
    target: Resolution
    observation: Observation
    mismatches: list[Mismatch] = Field(default_factory=list)
    verdict: Verdict
    headline: str
    suggestions: list[Suggestion] = Field(default_factory=list)
    # The surface_sha256 of the pin that this run made, if any.
    pin_surface_sha256: str | None = None

    model_config = {"populate_by_name": True}


class PinnedHints(BaseModel):
    """What a tool declares about itself. Each one is required, so that no change can go unseen."""

    readOnlyHint: bool | None  # noqa: N815 - the names of the protocol
    destructiveHint: bool | None  # noqa: N815
    idempotentHint: bool | None  # noqa: N815
    openWorldHint: bool | None  # noqa: N815


class PinnedTool(BaseModel):
    name: str
    name_sha256: str
    description: str | None = None
    description_sha256: str
    input_schema_sha256: str
    other_sha256: str
    annotations: PinnedHints


def surface_digest(tools: list[PinnedTool]) -> str:
    surface = [tool.model_dump(exclude={"name", "description"}) for tool in tools]
    return sha256(json.dumps(surface, sort_keys=True).encode()).hexdigest()


class TrustPin(BaseModel):
    schema_: Literal["mcp-audit.trust-pin/2"] = Field(default="mcp-audit.trust-pin/2", alias="schema")
    created_at: str
    target: str
    # Texts are for reading only and can be hidden; pins are compared by these digests.
    target_sha256: str
    server_name: str | None = None
    package: str | None = None
    version: str | None = None
    protocol_version: str | None = None
    surface_sha256: str
    tools: list[PinnedTool]

    model_config = {"populate_by_name": True}

    @model_validator(mode="after")
    def _is_sound(self) -> TrustPin:
        if len({tool.name_sha256 for tool in self.tools}) < len(self.tools):
            raise ValueError("a tool is listed twice")
        if surface_digest(self.tools) != self.surface_sha256:
            raise ValueError("the digest does not match the tools")
        return self
