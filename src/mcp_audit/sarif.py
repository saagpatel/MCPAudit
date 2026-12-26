"""SARIF 2.1.0 output generator for mcp-audit findings."""

from __future__ import annotations

from hashlib import sha256
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any
from urllib.parse import quote

from mcp_audit.analyzer import PermissionAnalyzer
from mcp_audit.coverage import missing_checks
from mcp_audit.models import (
    AnnotationFinding,
    ArtifactVerifyFinding,
    ArtifactVerifyKind,
    ArtifactVerifySeverity,
    AuditReport,
    AuthorizationFinding,
    CapabilityFinding,
    CheckCoverage,
    Confidence,
    ConfigHealthFinding,
    ConfigHealthSeverity,
    DriftFinding,
    EgressFinding,
    EgressKind,
    EgressSeverity,
    EscalationFinding,
    EscalationKind,
    EscalationSeverity,
    InjectionFinding,
    InjectionSeverity,
    IntegrityFinding,
    IntegrityKind,
    IntegritySeverity,
    PackageVerifyFinding,
    PackageVerifyKind,
    PackageVerifySeverity,
    PermissionCategory,
    PermissionFinding,
    PinIntegrityFinding,
    ProtocolFinding,
    ProvenanceFinding,
    ProvenanceKind,
    ProvenanceSeverity,
    SchemaFinding,
    ServerAudit,
    ShadowingFinding,
    ShadowingKind,
    ShadowingSeverity,
    SsrfFinding,
    SsrfSeverity,
    TrifectaFinding,
    TrifectaSeverity,
)
from mcp_audit.normalize import render_invisibles
from mcp_audit.redaction import report_path
from mcp_audit.review_discovery import server_identity
from mcp_audit.taxonomy import (
    ANNOTATION_CONTRADICTION,
    ARTIFACT_VERIFY_FINDINGS,
    EGRESS_FINDINGS,
    ESCALATION_FINDINGS,
    FINDING_COPY,
    INJECTION_FINDINGS,
    INTEGRITY_FINDINGS,
    OBSERVED_ANNOTATION_CONTRADICTION,
    PACKAGE_VERIFY_FINDINGS,
    PERMISSION_FINDINGS,
    PIN_INTEGRITY_FINDING,
    PROVENANCE_FINDINGS,
    SHADOWING_FINDINGS,
    SSRF_FINDINGS,
    TRIFECTA_FINDINGS,
    config_health_rule_id,
    finding_url,
    format_rule_of_two,
    render_finding_reference,
)

_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)

# Fixed rule IDs per PermissionCategory.
_RULE_IDS: dict[PermissionCategory, str] = {
    category: metadata.rule_id for category, metadata in PERMISSION_FINDINGS.items()
}

_RULE_DESCRIPTIONS: dict[PermissionCategory, str] = {
    category: metadata.description for category, metadata in PERMISSION_FINDINGS.items()
}

# Confidence levels that trigger at least a "warning" in SARIF
_HIGH_CONFIDENCE = {Confidence.DECLARED, Confidence.HIGH, Confidence.MANUAL, Confidence.LLM}

# Injection-specific SARIF rule IDs
_INJECTION_RULE_IDS: dict[InjectionSeverity, str] = {
    severity: metadata.rule_id for severity, metadata in INJECTION_FINDINGS.items()
}

_INJECTION_RULE_DESCRIPTIONS = {
    metadata.rule_id: metadata.description for metadata in INJECTION_FINDINGS.values()
}

# SSRF-specific SARIF rule IDs
_SSRF_RULE_IDS: dict[SsrfSeverity, str] = {
    severity: metadata.rule_id for severity, metadata in SSRF_FINDINGS.items()
}

_SSRF_RULE_DESCRIPTIONS = {metadata.rule_id: metadata.description for metadata in SSRF_FINDINGS.values()}

# Egress-specific SARIF rule IDs (keyed by kind: MCP040 outside-allowlist, 041 unbounded, 042 residual)
_EGRESS_RULE_IDS: dict[EgressKind, str] = {
    kind: metadata.rule_id for kind, metadata in EGRESS_FINDINGS.items()
}

_EGRESS_RULE_DESCRIPTIONS = {metadata.rule_id: metadata.description for metadata in EGRESS_FINDINGS.values()}

# Trifecta-specific SARIF rule IDs
_TRIFECTA_RULE_IDS: dict[TrifectaSeverity, str] = {
    severity: metadata.rule_id for severity, metadata in TRIFECTA_FINDINGS.items()
}

_TRIFECTA_RULE_DESCRIPTIONS = {
    metadata.rule_id: metadata.description for metadata in TRIFECTA_FINDINGS.values()
}

_DRIFT_RULE_ID = "MCP009"
_POLICY_RULE_ID = "MCP010"

# Shadowing-specific SARIF rule IDs
_SHADOWING_RULE_IDS: dict[ShadowingKind, str] = {
    kind: metadata.rule_id for kind, metadata in SHADOWING_FINDINGS.items()
}

_SHADOWING_RULE_DESCRIPTIONS = {
    metadata.rule_id: metadata.description for metadata in SHADOWING_FINDINGS.values()
}

# Escalation-specific SARIF rule IDs (keyed by kind: MCP018 capability, MCP019 description-injection)
_ESCALATION_RULE_IDS: dict[EscalationKind, str] = {
    kind: metadata.rule_id for kind, metadata in ESCALATION_FINDINGS.items()
}

_ESCALATION_RULE_DESCRIPTIONS = {
    metadata.rule_id: metadata.description for metadata in ESCALATION_FINDINGS.values()
}

# Provenance-specific SARIF rule IDs (keyed by kind: MCP020 command, 021 args, 022 url, 023 credentials)
_PROVENANCE_RULE_IDS: dict[ProvenanceKind, str] = {
    kind: metadata.rule_id for kind, metadata in PROVENANCE_FINDINGS.items()
}

_PROVENANCE_RULE_DESCRIPTIONS = {
    metadata.rule_id: metadata.description for metadata in PROVENANCE_FINDINGS.values()
}

# Integrity-specific SARIF rule IDs (keyed by kind: MCP024 artifact drift)
_INTEGRITY_RULE_IDS: dict[IntegrityKind, str] = {
    kind: metadata.rule_id for kind, metadata in INTEGRITY_FINDINGS.items()
}

_INTEGRITY_RULE_DESCRIPTIONS = {
    metadata.rule_id: metadata.description for metadata in INTEGRITY_FINDINGS.values()
}

# Package-verification SARIF rule IDs (keyed by kind: MCP025 registry hash drift)
_PACKAGE_VERIFY_RULE_IDS: dict[PackageVerifyKind, str] = {
    kind: metadata.rule_id for kind, metadata in PACKAGE_VERIFY_FINDINGS.items()
}

_PACKAGE_VERIFY_RULE_DESCRIPTIONS = {
    metadata.rule_id: metadata.description for metadata in PACKAGE_VERIFY_FINDINGS.values()
}

# Byte-level artifact-verification SARIF rule IDs (all kinds map to MCP026).
_ARTIFACT_VERIFY_RULE_IDS: dict[ArtifactVerifyKind, str] = {
    kind: metadata.rule_id for kind, metadata in ARTIFACT_VERIFY_FINDINGS.items()
}

# MCP026 covers three kinds; combine their descriptions for the single SARIF rule.
_ARTIFACT_VERIFY_RULE_DESCRIPTIONS = {
    rule_id: " ".join(
        sorted({m.description for m in ARTIFACT_VERIFY_FINDINGS.values() if m.rule_id == rule_id})
    )
    for rule_id in {m.rule_id for m in ARTIFACT_VERIFY_FINDINGS.values()}
}


def _artifact_uri(config_path: str | None, *, shown: bool = False) -> str:
    if not config_path:
        return "file:///unknown"
    path = Path(config_path)
    if not path.is_absolute():
        path = path.resolve()
    if shown:  # the working directory can hold a login too
        path = Path(report_path(path))
    return path.as_uri() if path.is_absolute() else f"file:///{quote(str(path))}"


def _with_real_paths(report: AuditReport, scanned: AuditReport) -> tuple[AuditReport, dict[str, str]]:
    """Put the scanned config paths into a redacted copy, and say how each address is shown.

    Two configs can look the same once a login is left out, but a result belongs to one of them.
    """
    shown: dict[str, str] = {}
    audits = []
    for audit, scanned_audit in zip(report.audits, scanned.audits, strict=True):
        real = scanned_audit.server.config_path
        shown[_artifact_uri(real)] = _artifact_uri(audit.server.config_path, shown=True)
        server = audit.server.model_copy(update={"config_path": real})
        audits.append(audit.model_copy(update={"server": server}))
    findings = []
    for finding, source in zip(report.config_health_findings, scanned.config_health_findings, strict=True):
        for path, real in zip(finding.config_paths, source.config_paths, strict=True):
            shown[_artifact_uri(real)] = _artifact_uri(path, shown=True)
        findings.append(finding.model_copy(update={"config_paths": source.config_paths}))
    return report.model_copy(update={"audits": audits, "config_health_findings": findings}), shown


def _config_health_rule_id(finding_type: str) -> str:
    """Map each config-health kind to a deterministic SARIF rule identifier."""
    return config_health_rule_id(finding_type)


def _unique_config_health_findings(
    findings: list[ConfigHealthFinding],
) -> list[ConfigHealthFinding]:
    by_type: dict[str, ConfigHealthFinding] = {}
    for finding in findings:
        by_type.setdefault(finding.finding_type, finding)
    return [by_type[finding_type] for finding_type in sorted(by_type)]


_SOURCE_SKIP_RULE_DESCRIPTION = "A discovered config source was skipped by review limits and not audited."


def _skipped_source_findings(report: AuditReport) -> list[ConfigHealthFinding]:
    """Project each source-skip warning without including unrelated parse failures."""
    findings: list[ConfigHealthFinding] = []
    for warning in report.warnings:
        if warning.code != "review_source_skipped":
            continue
        paths = [
            path
            for finding in report.config_health_findings
            if finding.finding_type == "config_parse_failure"
            for path in finding.config_paths
            if warning.message.startswith(f"Review source skipped: {path}: ")
        ]
        findings.append(
            ConfigHealthFinding(
                finding_type="config_parse_failure",
                severity=ConfigHealthSeverity.HIGH,
                summary=f"{warning.message} Select this source explicitly with --config FILE.",
                remediation="Select this source explicitly with --config FILE.",
                config_paths=paths,
            )
        )
    return findings


class SarifGenerator:
    """Converts an AuditReport into a SARIF 2.1.0 document."""

    def generate(
        self, report: AuditReport, *, profile: str = "compatibility", scanned: AuditReport | None = None
    ) -> dict[str, Any]:
        """Return SARIF with source skips, or all config-health findings in extended mode.

        ``scanned`` is the report with its real paths, if ``report`` is already a redacted copy.
        """
        return self._generate_redacted(report.redacted(), profile=profile, scanned=scanned or report)

    def _generate_redacted(
        self, report: AuditReport, *, profile: str = "compatibility", scanned: AuditReport | None = None
    ) -> dict[str, Any]:
        """Render a scan-local credential-redacted snapshot."""
        display = report
        report, shown = _with_real_paths(report, scanned or report)
        if profile not in {"compatibility", "extended"}:
            raise ValueError(f"Unknown SARIF profile: {profile}")
        try:
            tool_version = pkg_version("mcp-audits")
        except PackageNotFoundError:
            tool_version = "0.0.0"

        source_skips = profile == "compatibility"
        config_health = (
            report.config_health_findings if not source_skips else _skipped_source_findings(display)
        )
        document: dict[str, Any] = {
            "version": "2.1.0",
            "$schema": _SARIF_SCHEMA,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "mcp-audit",
                            "version": tool_version,
                            "informationUri": "https://github.com/saagpatel/MCPAudit",
                            "rules": self._make_rules(
                                config_health,
                                source_skips=source_skips,
                                observed=any(
                                    finding.basis == "observed"
                                    for audit in report.audits
                                    for finding in audit.annotation_findings
                                ),
                            ),
                        }
                    },
                    "results": self._make_results(
                        report, config_health=config_health, source_skips=source_skips
                    ),
                }
            ],
        }
        run = document["runs"][0]
        from mcp_audit.taxonomy import AUTHORIZATION_FINDINGS, PROTOCOL_FINDINGS

        observed_protocol_rules = {
            finding.rule_id for audit in report.audits for finding in audit.protocol_findings
        } | {finding.rule_id for audit in report.audits for finding in audit.authorization_findings}
        run["tool"]["driver"]["rules"].extend(
            {
                "id": rule_id,
                "name": metadata.title.replace(" ", ""),
                "shortDescription": {"text": metadata.title},
                "fullDescription": {"text": metadata.description},
                "help": {"text": metadata.remediation},
                "defaultConfiguration": {
                    "level": "error"
                    if metadata.severity == "high"
                    else "warning"
                    if metadata.severity == "medium"
                    else "note"
                },
            }
            for rule_id, metadata in (PROTOCOL_FINDINGS | AUTHORIZATION_FINDINGS).items()
            if rule_id in observed_protocol_rules
        )
        if any(audit.pin_integrity_findings for audit in report.audits):
            run["tool"]["driver"]["rules"].append(
                {
                    "id": PIN_INTEGRITY_FINDING.rule_id,
                    "name": "PinIntegrityMCP027",
                    "shortDescription": {"text": PIN_INTEGRITY_FINDING.title},
                    "fullDescription": {"text": PIN_INTEGRITY_FINDING.description},
                    "help": {"text": PIN_INTEGRITY_FINDING.remediation},
                    "defaultConfiguration": {"level": "error"},
                    "properties": {"category": "pin_integrity", "severity": "high"},
                }
            )
        for rule in run["tool"]["driver"]["rules"]:
            rule_id = rule["id"]
            rule["helpUri"] = finding_url(rule_id)
            rule["help"]["text"] += f"\nsee: {finding_url(rule_id)}"
            rule["help"]["markdown"] = render_finding_reference(rule_id)
        for result in run["results"]:
            result["message"]["text"] += f"\nsee: {finding_url(result['ruleId'])}"
            places = [spot["physicalLocation"]["artifactLocation"] for spot in result.get("locations", [])]
            uris = {place["uri"] for place in places}
            for place in places:
                place["uri"] = shown.get(place["uri"], place["uri"])
            sources = [
                {
                    "config_path": audit.server.config_path,
                    "source_label": audit.server.source_label,
                    "config_pointer": audit.server.config_pointer,
                    "identity": server_identity(audit.server),
                }
                for audit, real in zip(display.audits, report.audits, strict=True)
                if _artifact_uri(real.server.config_path) in uris
            ]
            if sources:
                result.setdefault("properties", {})["config_sources"] = sources
        coverage = {
            check: {"state": value.state, "reason": value.reason} for check, value in report.coverage.items()
        }
        document["runs"][0]["properties"] = {"mcpAuditCoverage": coverage}
        canaries = [
            {
                "server": audit.server.name,
                "status": audit.canary.status,
                "completed_calls": audit.canary.completed_calls,
                "call_budget": audit.canary.call_budget,
                "client_identity": audit.canary.client_identity,
                **(
                    {
                        "client_identities": audit.canary.client_identities,
                        "baseline_source": audit.canary.baseline_source,
                    }
                    if audit.canary.client_identities
                    else {}
                ),
                "elapsed_seconds": audit.canary.elapsed_seconds,
                "not_excluded": audit.canary.not_excluded,
                "not_excluded_descriptions": audit.canary.not_excluded_descriptions,
            }
            for audit in report.audits
            if audit.canary is not None
        ]
        coverage_notifications = self._coverage_notifications(report.coverage)
        coverage_notifications.extend(
            {
                "level": "warning",
                "message": {"text": warning.message},
                "descriptor": {"id": f"MCP-{warning.code.upper().replace('_', '-')}"},
                "properties": warning.model_dump(),
            }
            for warning in report.warnings
            if warning.code
            in {
                "project_config_not_connected",
                "authorization_probe_incomplete",
                "review_source_skipped",
                "no_sources_reviewed",
            }
        )
        if canaries or coverage_notifications:
            invocation: dict[str, Any] = {"executionSuccessful": True}
            if canaries:
                invocation["properties"] = {"mcpAuditCanary": canaries}
            if coverage_notifications:
                invocation["toolExecutionNotifications"] = coverage_notifications
            document["runs"][0]["invocations"] = [invocation]
        return document

    def _coverage_notifications(self, coverage: dict[str, CheckCoverage]) -> list[dict[str, Any]]:
        if not coverage:
            return [
                {
                    "level": "warning",
                    "message": {
                        "text": "Coverage is unknown because this report predates coverage tracking."
                    },
                    "descriptor": {"id": "MCP-COVERAGE-UNKNOWN"},
                }
            ]
        notifications: list[dict[str, Any]] = []
        missing = missing_checks(coverage)
        if missing:
            notifications.append(
                {
                    "level": "warning",
                    "message": {
                        "text": (
                            f"Coverage is unknown for checks with no recorded state: {', '.join(missing)}."
                        )
                    },
                    "descriptor": {"id": "MCP-COVERAGE-UNKNOWN"},
                }
            )
        for check, value in sorted(coverage.items()):
            if value.state not in {"partial", "not_run"}:
                continue
            reason = f" ({value.reason})" if value.reason else ""
            notifications.append(
                {
                    "level": "warning",
                    "message": {"text": f"Check '{check}' is {value.state}{reason}."},
                    "descriptor": {"id": f"MCP-COVERAGE-{value.state.upper()}"},
                }
            )
        return notifications

    def _make_rules(
        self,
        config_health: list[ConfigHealthFinding] | None = None,
        *,
        source_skips: bool = False,
        observed: bool = False,
    ) -> list[dict[str, Any]]:
        """One driver rule per PermissionCategory plus injection rules MCP007/MCP008."""
        perm_rules = [
            {
                "id": rule_id,
                "name": PERMISSION_FINDINGS[cat].title.replace(" ", ""),
                "shortDescription": {"text": PERMISSION_FINDINGS[cat].title},
                "fullDescription": {"text": _RULE_DESCRIPTIONS[cat]},
                "help": {"text": PERMISSION_FINDINGS[cat].remediation},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {
                    "category": cat.value,
                    "severity": PERMISSION_FINDINGS[cat].severity,
                },
            }
            for cat, rule_id in _RULE_IDS.items()
        ]
        injection_rules = [
            {
                "id": rule_id,
                "name": f"PromptInjection{rule_id}",
                "shortDescription": {"text": desc},
                "fullDescription": {"text": desc},
                "help": {"text": _injection_help(rule_id)},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "prompt_injection"},
            }
            for rule_id, desc in _INJECTION_RULE_DESCRIPTIONS.items()
        ]
        ssrf_rules = [
            {
                "id": rule_id,
                "name": f"Ssrf{rule_id}",
                "shortDescription": {"text": desc},
                "fullDescription": {"text": desc},
                "help": {"text": _ssrf_help(rule_id)},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "ssrf"},
            }
            for rule_id, desc in _SSRF_RULE_DESCRIPTIONS.items()
        ]
        egress_rules = [
            {
                "id": rule_id,
                "name": f"Egress{rule_id}",
                "shortDescription": {"text": desc},
                "fullDescription": {"text": desc},
                "help": {"text": _egress_help(rule_id)},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "egress"},
            }
            for rule_id, desc in _EGRESS_RULE_DESCRIPTIONS.items()
        ]
        contract_rules = [
            {
                "id": _DRIFT_RULE_ID,
                "name": "ToolSchemaDrift",
                "shortDescription": {"text": "Tool schema drift"},
                "fullDescription": {
                    "text": "A tool was added, removed, or changed compared with the pin baseline."
                },
                "help": {"text": "Review the drift finding before refreshing the pin baseline."},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "schema_drift", "severity": "medium"},
            },
            {
                "id": _POLICY_RULE_ID,
                "name": "PolicyGateViolation",
                "shortDescription": {"text": "Policy gate violation"},
                "fullDescription": {"text": "The completed scan failed a local policy rule."},
                "help": {"text": "Review the policy violation and adjust the server or policy."},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "policy", "severity": "high"},
            },
        ]
        trifecta_rules = [
            {
                "id": rule_id,
                "name": f"Trifecta{rule_id}",
                "shortDescription": {"text": desc},
                "fullDescription": {"text": desc},
                "help": {"text": _trifecta_help(rule_id)},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "trifecta"},
            }
            for rule_id, desc in _TRIFECTA_RULE_DESCRIPTIONS.items()
        ]
        shadowing_rules = [
            {
                "id": rule_id,
                "name": f"Shadowing{rule_id}",
                "shortDescription": {"text": desc},
                "fullDescription": {"text": desc},
                "help": {"text": _shadowing_help(rule_id)},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "tool_shadowing"},
            }
            for rule_id, desc in _SHADOWING_RULE_DESCRIPTIONS.items()
        ]
        escalation_rules = [
            {
                "id": rule_id,
                "name": f"Escalation{rule_id}",
                "shortDescription": {"text": desc},
                "fullDescription": {"text": desc},
                "help": {"text": _escalation_help(rule_id)},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "capability_escalation"},
            }
            for rule_id, desc in _ESCALATION_RULE_DESCRIPTIONS.items()
        ]
        provenance_rules = [
            {
                "id": rule_id,
                "name": f"Provenance{rule_id}",
                "shortDescription": {"text": desc},
                "fullDescription": {"text": desc},
                "help": {"text": _provenance_help(rule_id)},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "provenance"},
            }
            for rule_id, desc in _PROVENANCE_RULE_DESCRIPTIONS.items()
        ]
        integrity_rules = [
            {
                "id": rule_id,
                "name": f"Integrity{rule_id}",
                "shortDescription": {"text": desc},
                "fullDescription": {"text": desc},
                "help": {"text": _integrity_help(rule_id)},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "integrity"},
            }
            for rule_id, desc in _INTEGRITY_RULE_DESCRIPTIONS.items()
        ]
        package_verify_rules = [
            {
                "id": rule_id,
                "name": f"PackageVerify{rule_id}",
                "shortDescription": {"text": desc},
                "fullDescription": {"text": desc},
                "help": {"text": _package_verify_help(rule_id)},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "package_verify"},
            }
            for rule_id, desc in _PACKAGE_VERIFY_RULE_DESCRIPTIONS.items()
        ]
        artifact_verify_rules = [
            {
                "id": rule_id,
                "name": f"ArtifactVerify{rule_id}",
                "shortDescription": {"text": desc},
                "fullDescription": {"text": desc},
                "help": {"text": _artifact_verify_help(rule_id)},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "artifact_verify"},
            }
            for rule_id, desc in _ARTIFACT_VERIFY_RULE_DESCRIPTIONS.items()
        ]
        config_health_rules = [
            {
                "id": _config_health_rule_id(finding.finding_type),
                "name": f"ConfigHealth{finding.finding_type.title().replace('_', '')}",
                "shortDescription": {"text": finding.finding_type.replace("_", " ").title()},
                "fullDescription": {
                    "text": _SOURCE_SKIP_RULE_DESCRIPTION if source_skips else finding.summary
                },
                "help": {"text": finding.remediation},
                "helpUri": "https://github.com/saagpatel/MCPAudit#readme",
                "properties": {"category": "config_health", "severity": finding.severity.value},
            }
            for finding in _unique_config_health_findings(config_health or [])
        ]
        schema_rules = [
            {
                "id": rule_id,
                "name": f"SchemaRule{rule_id}",
                "shortDescription": {"text": title},
                "fullDescription": {"text": title},
                "help": {"text": FINDING_COPY[rule_id].how_to_fix},
                "properties": {"category": "schema_metadata"},
            }
            for rule_id, title in (
                ("MCP051", "Invalid MCP header declaration"),
                ("MCP052", "Credential parameter mirrored to a header"),
                ("MCP053", "External schema reference"),
                ("MCP054", "Unexpected icon source"),
            )
        ]
        return (
            perm_rules
            + [
                {
                    "id": ANNOTATION_CONTRADICTION.rule_id,
                    "name": "AnnotationContradiction",
                    "shortDescription": {"text": ANNOTATION_CONTRADICTION.title},
                    "fullDescription": {"text": ANNOTATION_CONTRADICTION.description},
                    "help": {"text": ANNOTATION_CONTRADICTION.remediation},
                    "defaultConfiguration": {"level": "warning"},
                }
            ]
            # MCP055 is listed only when a report carries one, so reports without
            # --canary-observe keep their existing SARIF bytes.
            + (
                [
                    {
                        "id": OBSERVED_ANNOTATION_CONTRADICTION.rule_id,
                        "name": "ObservedAnnotationContradiction",
                        "shortDescription": {"text": OBSERVED_ANNOTATION_CONTRADICTION.title},
                        "fullDescription": {"text": OBSERVED_ANNOTATION_CONTRADICTION.description},
                        "help": {"text": OBSERVED_ANNOTATION_CONTRADICTION.remediation},
                        "defaultConfiguration": {"level": "error"},
                    }
                ]
                if observed
                else []
            )
            + injection_rules
            + ssrf_rules
            + egress_rules
            + trifecta_rules
            + shadowing_rules
            + escalation_rules
            + provenance_rules
            + integrity_rules
            + package_verify_rules
            + artifact_verify_rules
            + contract_rules
            + config_health_rules
            + schema_rules
        )

    def _make_results(
        self,
        report: AuditReport,
        *,
        config_health: list[ConfigHealthFinding] | None = None,
        source_skips: bool = False,
    ) -> list[dict[str, Any]]:
        """One result per (server, tool, category) triple, plus injection findings."""
        results: list[dict[str, Any]] = []
        for audit in report.audits:
            alert_score = self._permission_alert_score(audit)
            if audit.annotations_missing:
                results.append(self._make_annotations_missing_result(audit))
            for permission_finding in audit.permissions:
                results.append(self._make_result(permission_finding, audit, alert_score=alert_score))
            for annotation_finding in audit.annotation_findings:
                results.append(self._make_annotation_result(annotation_finding, audit))
            observed_findings: list[ProtocolFinding | AuthorizationFinding] = [
                *audit.protocol_findings,
                *audit.authorization_findings,
            ]
            for protocol in observed_findings:
                results.append(
                    {
                        "ruleId": protocol.rule_id,
                        "level": "error"
                        if protocol.severity == "high"
                        else "warning"
                        if protocol.severity == "medium"
                        else "note",
                        "message": {"text": protocol.summary},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": _artifact_uri(audit.server.config_path),
                                    }
                                }
                            }
                        ],
                        "partialFingerprints": {
                            "mcpAuditStableId": _stable_fingerprint(
                                protocol.rule_id,
                                audit.server.name,
                                protocol.target_name,
                            )
                        },
                        "properties": protocol.model_dump(mode="json"),
                    }
                )
            for capability_finding in audit.capability_findings:
                results.append(self._make_capability_result(capability_finding, audit))
            for inj in audit.injection_findings:
                results.append(self._make_injection_result(inj, audit))
            for schema_finding in audit.schema_findings:
                results.append(self._make_schema_result(schema_finding, audit))
            for ssrf in audit.ssrf_findings:
                results.append(self._make_ssrf_result(ssrf, audit))
            for egress in audit.egress_findings:
                results.append(self._make_egress_result(egress, audit))
            for trifecta in audit.trifecta_findings:
                results.append(self._make_trifecta_result(trifecta, audit))
            for escalation in audit.escalation_findings:
                results.append(self._make_escalation_result(escalation, audit))
            for provenance in audit.provenance_findings:
                results.append(self._make_provenance_result(provenance, audit))
            for integrity in audit.integrity_findings:
                results.append(self._make_integrity_result(integrity, audit))
            for package_verify in audit.package_verify_findings:
                results.append(self._make_package_verify_result(package_verify, audit))
            for artifact_verify in audit.artifact_verify_findings:
                results.append(self._make_artifact_verify_result(artifact_verify, audit))
            for pin_integrity in audit.pin_integrity_findings:
                results.append(self._make_pin_integrity_result(pin_integrity, audit))
            for drift_finding in audit.drift_findings:
                results.append(self._make_drift_result(drift_finding, audit))
        for fleet_trifecta in report.fleet_trifecta_findings:
            results.append(self._make_fleet_trifecta_result(fleet_trifecta))
        for shadowing in report.shadowing_findings:
            results.append(self._make_shadowing_result(shadowing))
        if report.policy_result is not None:
            for violation in report.policy_result.violations:
                results.append(self._make_policy_result(violation))
        results.extend(
            self._make_config_health_result(finding, source_skip=source_skips)
            for finding in config_health or []
        )
        for result in results:
            message = result.get("message")
            if isinstance(message, dict) and isinstance(message.get("text"), str):
                message["text"] = render_invisibles(message["text"])
        return results

    def _make_config_health_result(
        self, finding: ConfigHealthFinding, *, source_skip: bool = False
    ) -> dict[str, Any]:
        rule_id = _config_health_rule_id(finding.finding_type)
        # Compatibility source skips stay warnings while keeping the report's HIGH severity.
        level = (
            "warning"
            if source_skip
            else {"high": "error", "medium": "warning", "low": "note"}[finding.severity.value]
        )
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": finding.summary},
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(rule_id, finding.server_name or "", finding.summary)
            },
            "properties": {
                "finding_type": finding.finding_type,
                "server_name": finding.server_name,
                "details": finding.details,
                "remediation": finding.remediation,
                "severity": finding.severity.value,
            },
        }
        if finding.config_paths:
            result["locations"] = [
                {"physicalLocation": {"artifactLocation": {"uri": _artifact_uri(path)}}}
                for path in finding.config_paths
            ]
        return result

    def _make_annotation_result(self, finding: AnnotationFinding, audit: ServerAudit) -> dict[str, Any]:
        """Keep declaration/evidence contradictions separate from capability results."""
        return {
            "ruleId": finding.rule_id,
            "level": "error" if finding.severity == "high" else "warning",
            "message": {
                "text": (
                    f"Tool '{finding.tool_name}' on server '{audit.server.name}' declares "
                    f"{finding.hint}={str(finding.declared_value).lower()}, contradicting "
                    + (
                        f"behavior observed in a sandboxed canary call ({'; '.join(finding.evidence)}). "
                        if finding.basis == "observed"
                        else f"{finding.category.value} keyword evidence ({finding.confidence.value}). "
                    )
                    + f"Suggested action: {finding.remediation}"
                )
            },
            "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": _artifact_uri(audit.server.config_path)}}}
            ],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(
                    finding.rule_id,
                    audit.server.name,
                    f"{finding.tool_name}:{finding.hint}:{finding.category.value}",
                )
            },
            "properties": finding.model_dump(mode="json"),
        }

    def _permission_alert_score(self, audit: ServerAudit) -> float:
        """Retain capability alert levels across the numerical scoring migration."""
        if audit.permission_alert_score is not None:
            return audit.permission_alert_score
        composite = audit.risk_score.composite if audit.risk_score else 0.0
        if audit.risk_score and audit.tools:
            # Keep capability alert levels compatible when annotation-only
            # contributions leave the numerical score. The FYI is always a note.
            annotations = [tool.annotations for tool in audit.tools]
            score = audit.risk_score
            composite = min(
                10.0,
                max(
                    score.file_access,
                    1.0 if any(a and a.read_only_hint is True for a in annotations) else 0.0,
                )
                + max(
                    score.network_access,
                    1.5 if any(a is None or a.open_world_hint is None for a in annotations) else 0.0,
                )
                + max(
                    score.destructive,
                    2.0
                    if any(
                        a is None or (a.read_only_hint is not True and a.destructive_hint is None)
                        for a in annotations
                    )
                    else 0.0,
                )
                + score.shell_execution
                + score.exfiltration,
            )
        return composite

    def _finding_level(
        self, finding: PermissionFinding, audit: ServerAudit, *, alert_score: float | None = None
    ) -> str:
        """Determine a compatible SARIF level from score and confidence."""
        composite = self._permission_alert_score(audit) if alert_score is None else alert_score
        if composite >= 7.0:
            return "error"
        # Only retained tool/category findings inherit the former declared warning.
        # Operator removals have already been applied to audit.permissions.
        legacy_declared = any(
            legacy.tool_name == finding.tool_name and legacy.category == finding.category
            for legacy in PermissionAnalyzer().legacy_annotation_findings(audit.tools)
        )
        if composite >= 3.0 or finding.confidence in _HIGH_CONFIDENCE or legacy_declared:
            return "warning"
        return "note"

    def _injection_level(self, finding: InjectionFinding) -> str:
        if finding.severity == InjectionSeverity.HIGH:
            return "error"
        if finding.severity == InjectionSeverity.MEDIUM:
            return "warning"
        return "note"

    def _ssrf_level(self, finding: SsrfFinding) -> str:
        if finding.severity == SsrfSeverity.HIGH:
            return "error"
        if finding.severity == SsrfSeverity.MEDIUM:
            return "warning"
        return "note"

    def _egress_level(self, finding: EgressFinding) -> str:
        if finding.severity == EgressSeverity.HIGH:
            return "error"
        if finding.severity == EgressSeverity.MEDIUM:
            return "warning"
        return "note"

    def _trifecta_level(self, finding: TrifectaFinding) -> str:
        if finding.severity == TrifectaSeverity.HIGH:
            return "error"
        return "warning"

    def _shadowing_level(self, finding: ShadowingFinding) -> str:
        if finding.severity == ShadowingSeverity.HIGH:
            return "error"
        return "warning"

    def _escalation_level(self, finding: EscalationFinding) -> str:
        if finding.severity == EscalationSeverity.HIGH:
            return "error"
        return "warning"

    def _provenance_level(self, finding: ProvenanceFinding) -> str:
        if finding.severity == ProvenanceSeverity.HIGH:
            return "error"
        return "warning"

    def _integrity_level(self, finding: IntegrityFinding) -> str:
        if finding.severity == IntegritySeverity.HIGH:
            return "error"
        return "warning"

    def _package_verify_level(self, finding: PackageVerifyFinding) -> str:
        if finding.severity == PackageVerifySeverity.HIGH:
            return "error"
        return "warning"

    def _artifact_verify_level(self, finding: ArtifactVerifyFinding) -> str:
        if finding.severity == ArtifactVerifySeverity.HIGH:
            return "error"
        return "warning"

    def _capability_level(self, finding: CapabilityFinding) -> str:
        if finding.severity == "high":
            return "error"
        if finding.severity == "medium" or finding.confidence in _HIGH_CONFIDENCE:
            return "warning"
        return "note"

    def _make_injection_result(self, finding: InjectionFinding, audit: ServerAudit) -> dict[str, Any]:
        """Build a SARIF result for a prompt injection finding."""
        rule_id = _INJECTION_RULE_IDS[finding.severity]
        level = self._injection_level(finding)
        config_path = audit.server.config_path
        uri = _artifact_uri(config_path)
        target_label = finding.target_type.value
        fingerprint_target = finding.target_name or finding.tool_name
        if finding.after_call is not None:
            fingerprint_target += f"\0runtime\0{target_label}\0{finding.pattern_name}"
        elif finding.instruction_pattern is not None:
            fingerprint_target += (
                f"\0metadata\0{target_label}\0{finding.instruction_pattern}\0{finding.field_path or '/'}"
            )
        msg = (
            f"Prompt injection pattern '{finding.pattern_name}' detected in {target_label} "
            f"'{finding.target_name or finding.tool_name}' on server '{audit.server.name}': "
            f"{finding.description.removesuffix('.')}. "
            f"Suggested action: {finding.remediation}"
        )
        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(rule_id, audit.server.name, fingerprint_target)
            },
            "properties": {
                "pattern": finding.pattern_name,
                "instruction_pattern": finding.instruction_pattern,
                "hunt_targets": finding.hunt_targets,
                "field_path": finding.field_path,
                "after_call": finding.after_call,
                "target_type": finding.target_type.value,
                "target_name": finding.target_name or finding.tool_name,
                "severity": finding.severity.value,
                "remediation": finding.remediation,
            },
        }

    def _make_capability_result(self, finding: CapabilityFinding, audit: ServerAudit) -> dict[str, Any]:
        """Build a SARIF result for a prompt or resource capability finding."""
        rule_id = finding.rule_id
        level = self._capability_level(finding)
        config_path = audit.server.config_path
        uri = _artifact_uri(config_path)
        msg = (
            f"{finding.target_type.value.title()} '{finding.target_name}' on server "
            f"'{audit.server.name}' has {finding.category.value} capability "
            f"(confidence: {finding.confidence.value}). Suggested action: {finding.remediation}"
        )
        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(rule_id, audit.server.name, finding.target_name)
            },
            "properties": {
                "target_type": finding.target_type.value,
                "category": finding.category.value,
                "confidence": finding.confidence.value,
                "severity": finding.severity,
                "remediation": finding.remediation,
            },
        }

    def _make_annotations_missing_result(self, audit: ServerAudit) -> dict[str, object]:
        """Keep default annotation uncertainty separate from scored capabilities."""
        rule_id = _RULE_IDS[PermissionCategory.DESTRUCTIVE]
        return {
            "ruleId": rule_id,
            "level": "note",
            "message": {
                "text": f"Server '{audit.server.name}' has tools with missing open-world or applicable "
                "destructive hints. Missing annotations do not establish capabilities."
            },
            "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": _artifact_uri(audit.server.config_path)}}}
            ],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(
                    f"{rule_id}/annotations_missing", audit.server.name, ""
                )
            },
            "properties": {"kind": "annotations_missing", "target_type": "server", "severity": "low"},
        }

    def _make_result(
        self, finding: PermissionFinding, audit: ServerAudit, *, alert_score: float | None = None
    ) -> dict[str, Any]:
        """Build a single SARIF result object."""
        rule_id = finding.rule_id
        level = self._finding_level(finding, audit, alert_score=alert_score)

        config_path = audit.server.config_path
        uri = _artifact_uri(config_path)

        msg = (
            f"Tool '{finding.tool_name}' on server '{audit.server.name}' "
            f"has {finding.category.value} capability "
            f"(confidence: {finding.confidence.value}). Suggested action: {finding.remediation}"
        )

        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(rule_id, audit.server.name, finding.tool_name)
            },
            "properties": {
                "target_type": "tool",
                "target_name": finding.tool_name,
                "category": finding.category.value,
                "confidence": finding.confidence.value,
                "source_trust": finding.source_trust.value,
                "analyzer": finding.analyzer,
                "analyzer_model": finding.analyzer_model,
                "analysis_status": finding.analysis_status.value,
                "severity": finding.severity,
                "remediation": finding.remediation,
            },
        }

    def _make_ssrf_result(self, finding: SsrfFinding, audit: ServerAudit) -> dict[str, Any]:
        """Build a SARIF result for an SSRF finding."""
        rule_id = _SSRF_RULE_IDS[finding.severity]
        level = self._ssrf_level(finding)
        config_path = audit.server.config_path
        uri = _artifact_uri(config_path)
        target_label = finding.target_type.value
        msg = (
            f"SSRF pattern '{finding.pattern_name}' detected in {target_label} "
            f"'{finding.target_name}' on server '{audit.server.name}': "
            f"{finding.description}. Suggested action: {finding.remediation}"
        )
        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(rule_id, audit.server.name, finding.target_name)
            },
            "properties": {
                "pattern": finding.pattern_name,
                "target_type": finding.target_type.value,
                "target_name": finding.target_name,
                "severity": finding.severity.value,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
            },
        }

    def _make_schema_result(self, finding: SchemaFinding, audit: ServerAudit) -> dict[str, Any]:
        """Build a SARIF result for a static schema metadata finding."""
        rule_id = finding.rule_id
        uri = _artifact_uri(audit.server.config_path)
        return {
            "ruleId": rule_id,
            "level": "warning" if finding.severity in {"high", "medium"} else "note",
            "message": {"text": f"{finding.title} in tool '{finding.tool_name}'."},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(rule_id, audit.server.name, finding.tool_name)
            },
            "properties": {"kind": finding.kind, "evidence": finding.evidence, "severity": finding.severity},
        }

    def _make_egress_result(self, finding: EgressFinding, audit: ServerAudit) -> dict[str, Any]:
        """Build a SARIF result for an egress (outbound-destination) finding."""
        rule_id = _EGRESS_RULE_IDS[finding.kind]
        level = self._egress_level(finding)
        config_path = audit.server.config_path
        uri = _artifact_uri(config_path)
        target_label = finding.target_type.value
        destination = finding.destination_host or "caller-controlled"
        msg = (
            f"Egress finding '{finding.kind.value}' detected in {target_label} "
            f"'{finding.target_name}' on server '{audit.server.name}' "
            f"(destination: {destination}): {finding.description}. "
            f"Suggested action: {finding.remediation}"
        )
        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(rule_id, audit.server.name, finding.target_name)
            },
            "properties": {
                "kind": finding.kind.value,
                "target_type": finding.target_type.value,
                "target_name": finding.target_name,
                "destination_host": finding.destination_host,
                "severity": finding.severity.value,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
            },
        }

    def _make_trifecta_result(self, finding: TrifectaFinding, audit: ServerAudit) -> dict[str, Any]:
        """Build a SARIF result for a per-server trifecta finding (MCP013)."""
        rule_id = _TRIFECTA_RULE_IDS[finding.severity]
        level = self._trifecta_level(finding)
        config_path = audit.server.config_path
        uri = _artifact_uri(config_path)
        leg1 = "; ".join(f"{s}/{t}" for s, t in finding.leg1_contributors)
        leg2 = "; ".join(f"{s}/{t}" for s, t in finding.leg2_contributors)
        leg3 = "; ".join(f"{s}/{t}" for s, t in finding.leg3_contributors)
        msg = (
            f"Lethal trifecta detected on server '{audit.server.name}': "
            f"leg1(file_read)=[{leg1}] "
            f"leg2(untrusted_ingestion)=[{leg2}] "
            f"leg3(exfiltration)=[{leg3}]. "
            f"Suggested action: {finding.remediation}"
        )
        if finding.rule_of_two is not None:
            msg += f" {format_rule_of_two(finding.rule_of_two)}."
        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(rule_id, audit.server.name, "trifecta")
            },
            "properties": {
                "target_type": "server",
                "target_name": audit.server.name,
                "severity": finding.severity.value,
                "is_fleet": False,
                "leg1_contributors": finding.leg1_contributors,
                "leg2_contributors": finding.leg2_contributors,
                "leg3_contributors": finding.leg3_contributors,
                "remediation": finding.remediation,
                "rule_of_two": finding.rule_of_two.model_dump() if finding.rule_of_two else None,
            },
        }

    def _make_fleet_trifecta_result(self, finding: TrifectaFinding) -> dict[str, Any]:
        """Build a SARIF result for a fleet-level trifecta advisory finding (MCP014)."""
        rule_id = _TRIFECTA_RULE_IDS[finding.severity]
        level = self._trifecta_level(finding)
        leg1 = "; ".join(f"{s}/{t}" for s, t in finding.leg1_contributors)
        leg2 = "; ".join(f"{s}/{t}" for s, t in finding.leg2_contributors)
        leg3 = "; ".join(f"{s}/{t}" for s, t in finding.leg3_contributors)
        msg = (
            f"Fleet-level lethal trifecta (advisory): "
            f"leg1(file_read)=[{leg1}] "
            f"leg2(untrusted_ingestion)=[{leg2}] "
            f"leg3(exfiltration)=[{leg3}]. "
            f"Suggested action: {finding.remediation}"
        )
        if finding.rule_of_two is not None:
            msg += f" {format_rule_of_two(finding.rule_of_two)}."
        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///unknown"}}}],
            "partialFingerprints": {"mcpAuditStableId": _stable_fingerprint(rule_id, "fleet", "trifecta")},
            "properties": {
                "target_type": "fleet",
                "target_name": "fleet",
                "severity": finding.severity.value,
                "is_fleet": True,
                "leg1_contributors": finding.leg1_contributors,
                "leg2_contributors": finding.leg2_contributors,
                "leg3_contributors": finding.leg3_contributors,
                "remediation": finding.remediation,
                "rule_of_two": finding.rule_of_two.model_dump() if finding.rule_of_two else None,
            },
        }

    def _make_shadowing_result(self, finding: ShadowingFinding) -> dict[str, Any]:
        """Build a SARIF result for a fleet-level shadowing finding (MCP015/016/017)."""
        rule_id = _SHADOWING_RULE_IDS[finding.kind]
        level = self._shadowing_level(finding)
        pairs = "; ".join(f"{srv}/{tool}" for srv, tool in finding.collisions)
        msg = (
            f"Tool-name shadowing ({finding.kind.value}) detected for '{finding.name}': "
            f"servers=[{pairs}]. "
            f"Suggested action: {finding.remediation}"
        )
        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///unknown"}}}],
            "partialFingerprints": {"mcpAuditStableId": _stable_fingerprint(rule_id, "fleet", finding.name)},
            "properties": {
                "kind": finding.kind.value,
                "severity": finding.severity.value,
                "canonical_name": finding.name,
                "collisions": finding.collisions,
                "remediation": finding.remediation,
            },
        }

    def _make_escalation_result(self, finding: EscalationFinding, audit: ServerAudit) -> dict[str, Any]:
        """Build a SARIF result for a per-server capability-escalation finding (MCP018/MCP019)."""
        rule_id = _ESCALATION_RULE_IDS[finding.kind]
        level = self._escalation_level(finding)
        config_path = audit.server.config_path
        uri = _artifact_uri(config_path)
        gained = (
            ", ".join(c.value for c in finding.gained_categories)
            if finding.kind == EscalationKind.CAPABILITY
            else ", ".join(finding.annotation_changes)
            if finding.kind == EscalationKind.ANNOTATION_DELTA
            else ", ".join(finding.gained_patterns)
        )
        msg = (
            f"Capability escalation ({finding.kind.value}) on tool '{finding.tool_name}' of server "
            f"'{audit.server.name}' vs pin baseline: gained [{gained}]. "
            f"Suggested action: {finding.remediation}"
        )
        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(rule_id, audit.server.name, finding.tool_name)
            },
            "properties": {
                "kind": finding.kind.value,
                "severity": finding.severity.value,
                "tool_name": finding.tool_name,
                "gained_categories": [c.value for c in finding.gained_categories],
                "gained_patterns": finding.gained_patterns,
                "annotation_changes": finding.annotation_changes,
                "remediation": finding.remediation,
            },
        }

    def _make_provenance_result(self, finding: ProvenanceFinding, audit: ServerAudit) -> dict[str, Any]:
        """Build a SARIF result for a per-server provenance finding (MCP020-023)."""
        rule_id = _PROVENANCE_RULE_IDS[finding.kind]
        level = self._provenance_level(finding)
        config_path = audit.server.config_path
        uri = _artifact_uri(config_path)
        msg = f"{finding.summary} Suggested action: {finding.remediation}"
        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(rule_id, audit.server.name, finding.kind.value)
            },
            "properties": {
                "kind": finding.kind.value,
                "severity": finding.severity.value,
                "baseline": finding.baseline,
                "current": finding.current,
                "gained_flags": finding.gained_flags,
                "remediation": finding.remediation,
            },
        }

    def _make_integrity_result(self, finding: IntegrityFinding, audit: ServerAudit) -> dict[str, Any]:
        """Build a SARIF result for a per-server launch-artifact integrity finding (MCP024)."""
        rule_id = _INTEGRITY_RULE_IDS[finding.kind]
        level = self._integrity_level(finding)
        config_path = audit.server.config_path
        uri = _artifact_uri(config_path)
        msg = f"{finding.summary} Suggested action: {finding.remediation}"
        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(rule_id, audit.server.name, finding.artifact_path)
            },
            "properties": {
                "kind": finding.kind.value,
                "severity": finding.severity.value,
                "artifact_path": finding.artifact_path,
                "baseline_hash": finding.baseline_hash,
                "current_hash": finding.current_hash,
                "remediation": finding.remediation,
            },
        }

    def _make_package_verify_result(
        self, finding: PackageVerifyFinding, audit: ServerAudit
    ) -> dict[str, Any]:
        """Build a SARIF result for a registry package-verification finding (MCP025)."""
        rule_id = _PACKAGE_VERIFY_RULE_IDS[finding.kind]
        level = self._package_verify_level(finding)
        config_path = audit.server.config_path
        uri = _artifact_uri(config_path)
        msg = f"{finding.summary} Suggested action: {finding.remediation}"
        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(
                    rule_id, audit.server.name, f"{finding.ecosystem}:{finding.package}:{finding.version}"
                )
            },
            "properties": {
                "kind": finding.kind.value,
                "severity": finding.severity.value,
                "ecosystem": finding.ecosystem,
                "package": finding.package,
                "version": finding.version,
                "baseline_hash": finding.baseline_hash,
                "current_hash": finding.current_hash,
                "remediation": finding.remediation,
            },
        }

    def _make_artifact_verify_result(
        self, finding: ArtifactVerifyFinding, audit: ServerAudit
    ) -> dict[str, Any]:
        """Build a SARIF result for a byte-level artifact-verification finding (MCP026)."""
        rule_id = _ARTIFACT_VERIFY_RULE_IDS[finding.kind]
        level = self._artifact_verify_level(finding)
        config_path = audit.server.config_path
        uri = _artifact_uri(config_path)
        msg = f"{finding.summary} Suggested action: {finding.remediation}"
        return {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(
                    rule_id,
                    audit.server.name,
                    f"{finding.kind.value}:{finding.ecosystem}:{finding.package}:{finding.version}",
                )
            },
            "properties": {
                "kind": finding.kind.value,
                "severity": finding.severity.value,
                "ecosystem": finding.ecosystem,
                "package": finding.package,
                "version": finding.version,
                "baseline_hash": finding.baseline_hash,
                "current_hash": finding.current_hash,
                "remediation": finding.remediation,
            },
        }

    def _make_pin_integrity_result(self, finding: PinIntegrityFinding, audit: ServerAudit) -> dict[str, Any]:
        """Build a SARIF result for an untrusted or modified signed pin (MCP027)."""
        rule_id = finding.rule_id
        return {
            "ruleId": rule_id,
            "level": "error",
            "message": {"text": f"{finding.summary} Suggested action: {finding.remediation}"},
            "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": _artifact_uri(audit.server.config_path)}}}
            ],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(rule_id, audit.server.name, finding.state)
            },
            "properties": {
                "state": finding.state,
                "kid": finding.kid,
                "server_name": finding.server_name,
                "severity": "high",
                "remediation": finding.remediation,
            },
        }

    def _make_drift_result(self, finding: DriftFinding, audit: ServerAudit) -> dict[str, Any]:
        config_path = audit.server.config_path
        uri = _artifact_uri(config_path)
        msg = (
            f"{finding.target_type.title()} '{finding.tool_name}' on server '{audit.server.name}' has "
            f"schema drift status '{finding.status.value}'. "
            f"Suggested action: {finding.remediation or 'Review before refreshing pins.'}"
        )
        if finding.kind or finding.requirement_level == "protocol_must":
            msg = f"{finding.summary} {msg}"
        return {
            "ruleId": _DRIFT_RULE_ID,
            "level": _severity_level(finding.severity),
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(
                    _DRIFT_RULE_ID,
                    audit.server.name,
                    f"{finding.surface}:{finding.tool_name}" + (f":{finding.kind}" if finding.kind else "")
                    if finding.source == "session"
                    else finding.tool_name,
                )
            },
            "properties": {
                **({"kind": finding.kind} if finding.kind else {}),
                "target_type": finding.target_type,
                "target_name": finding.tool_name,
                "status": finding.status.value,
                "source": finding.source,
                "severity": finding.severity,
                "after_call": finding.after_call,
                "surface": finding.surface,
                **(
                    {"requirement_level": finding.requirement_level}
                    if finding.requirement_level != "heuristic"
                    else {}
                ),
                "field_changes": [change.model_dump() for change in finding.field_changes],
                "remediation": finding.remediation,
            },
        }

    def _make_policy_result(self, violation: object) -> dict[str, Any]:
        from mcp_audit.models import PolicyViolation

        policy_violation = PolicyViolation.model_validate(violation)
        target = policy_violation.tool_name or policy_violation.server_name or "policy"
        msg = f"Policy rule '{policy_violation.rule}' failed: {policy_violation.message}"
        return {
            "ruleId": _POLICY_RULE_ID,
            "level": _severity_level(policy_violation.severity),
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///unknown"}}}],
            "partialFingerprints": {
                "mcpAuditStableId": _stable_fingerprint(
                    _POLICY_RULE_ID, policy_violation.server_name or "policy", target
                )
            },
            "properties": {
                "rule": policy_violation.rule,
                "server_name": policy_violation.server_name,
                "tool_name": policy_violation.tool_name,
                "severity": policy_violation.severity,
            },
        }


def _stable_fingerprint(rule_id: str, server_name: str, tool_name: str) -> str:
    payload = f"{rule_id}\0{server_name}\0{tool_name}".encode("utf-8", "backslashreplace")
    return sha256(payload).hexdigest()


def _injection_help(rule_id: str) -> str:
    remediations = {
        metadata.remediation for metadata in INJECTION_FINDINGS.values() if metadata.rule_id == rule_id
    }
    return " ".join(sorted(remediations))


def _ssrf_help(rule_id: str) -> str:
    remediations = {
        metadata.remediation for metadata in SSRF_FINDINGS.values() if metadata.rule_id == rule_id
    }
    return " ".join(sorted(remediations))


def _egress_help(rule_id: str) -> str:
    remediations = {
        metadata.remediation for metadata in EGRESS_FINDINGS.values() if metadata.rule_id == rule_id
    }
    return " ".join(sorted(remediations))


def _trifecta_help(rule_id: str) -> str:
    remediations = {
        metadata.remediation for metadata in TRIFECTA_FINDINGS.values() if metadata.rule_id == rule_id
    }
    return " ".join(sorted(remediations))


def _shadowing_help(rule_id: str) -> str:
    remediations = {
        metadata.remediation for metadata in SHADOWING_FINDINGS.values() if metadata.rule_id == rule_id
    }
    return " ".join(sorted(remediations))


def _escalation_help(rule_id: str) -> str:
    remediations = {
        metadata.remediation for metadata in ESCALATION_FINDINGS.values() if metadata.rule_id == rule_id
    }
    return " ".join(sorted(remediations))


def _provenance_help(rule_id: str) -> str:
    remediations = {
        metadata.remediation for metadata in PROVENANCE_FINDINGS.values() if metadata.rule_id == rule_id
    }
    return " ".join(sorted(remediations))


def _integrity_help(rule_id: str) -> str:
    remediations = {
        metadata.remediation for metadata in INTEGRITY_FINDINGS.values() if metadata.rule_id == rule_id
    }
    return " ".join(sorted(remediations))


def _package_verify_help(rule_id: str) -> str:
    remediations = {
        metadata.remediation for metadata in PACKAGE_VERIFY_FINDINGS.values() if metadata.rule_id == rule_id
    }
    return " ".join(sorted(remediations))


def _artifact_verify_help(rule_id: str) -> str:
    remediations = {
        metadata.remediation for metadata in ARTIFACT_VERIFY_FINDINGS.values() if metadata.rule_id == rule_id
    }
    return " ".join(sorted(remediations))


def _severity_level(severity: str) -> str:
    if severity == "high":
        return "error"
    if severity == "medium":
        return "warning"
    return "note"
