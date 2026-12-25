# Feedback To Fixtures

User feedback should become regression coverage whenever it describes a
repeatable false positive, false negative, output-shape problem, or policy gap.

## Intake Path

1. Ask for redacted MCP config, tool metadata, prompt/resource metadata, and the
   MCPAudit command that produced the result.
2. Classify the report as false positive, false negative, output contract,
   policy gate, pin lifecycle, or docs/adoption friction.
3. Add or update the smallest fixture that reproduces the case.
4. Add the expected finding, absence of finding, SARIF property, or policy
   violation assertion.
5. Keep credentials, internal hostnames, and private paths out of fixtures.

The public feedback issue template mirrors this intake path. A fixture-ready
report should include:

- the MCPAudit version and exact command mode;
- the smallest redacted config, tool, prompt, resource, policy, pin, JSON, or
  SARIF snippet that reproduces the issue;
- the expected regression assertion, such as a missing finding, unwanted
  finding, target metadata mismatch, policy result, or pin lifecycle behavior;
- confirmation that the redacted example can become a public fixture, or a note
  that private triage is needed first.

The dedicated field-report issue template narrows this process for beta
readiness. It asks for config-only output produced with
`mcp-audit check --include-discovered --output-json mcp-audit-field-report.json --redact`,
plus the setup shape and downstream consumer context needed to turn safe
external reports into fixtures.

## Fixture Targets

- Permission false positives or negatives: `tests/validation/servers/*.json`.
- JSON/SARIF compatibility issues: `tests/fixtures/reports/` plus output
  contract snapshot tests.
- Policy gaps: `examples/policies/` and `tests/test_policy.py`.
- Pin lifecycle issues: `tests/test_pinning.py` or CLI pin tests.
- Documentation confusion: adoption, pin maintenance, security review, or
  output contract docs.

## Active Follow-Up Lanes

Use these lanes to decide whether feedback is ready for implementation or
should remain in observation.

### Prompt And Resource Scoring

Completed issue: <https://github.com/saagpatel/MCPAudit/issues/61>

Before changing `risk_score.composite`, collect prompt/resource fixtures from
multiple server families. A useful fixture includes:

- prompt and resource names, descriptions, argument names, and URI templates;
- expected `non_tool_risk` categories and severities;
- at least one benign prompt/resource example that should not add risk;
- a short rationale for why composite scoring would help users triage the case.

Current public calibration coverage spans documentation, filesystem, GitHub,
PostgreSQL, Slack, calendar, container registry, vault, Jira, browser-session,
feature-flag, support-macro, and newsletter server families, plus benign memory
and glossary cases and a resource-only injection catalog. Across these the
corpus exercises every permission category and all seven injection patterns
(`ignore_instructions`, `system_override`, `prompt_leak`, `hidden_directive`,
`unicode_direction`, `role_injection`, `credential_harvest`) on prompt and
resource targets. Keep adding fixtures here before changing composite scoring.
`docs/COMPOSITE-SCORING-PROPOSAL.md` documents the future combined-score
proposal without changing current `risk_score.composite` behavior.

### Dashboard JSON Consumers

Completed issue: <https://github.com/saagpatel/MCPAudit/issues/59>

Before adding new JSON fields or CLI flags for dashboards, collect examples from
real consumers. A useful report includes:

- the dashboard or CI system consuming the JSON;
- the fields that were hard to use, missing, or too unstable;
- a redacted input report and the desired dashboard summary;
- whether the current `examples/consumers/dashboard_summary.py` output was
  sufficient.

The checked-in `tests/fixtures/reports/dashboard_status_report.json` fixture
models a mixed status page input with config-health, non-tool risk, policy, and
failed-connection signals.
`examples/consumers/dashboard_summary.py` now emits status counts, max risk
scores, policy failure count, and attention rows for status pages.

### External Field Reports

Current tracking doc: `maintainers/FIELD-REPORTS.md`
Tracking milestone: <https://github.com/saagpatel/MCPAudit/milestone/4>
Contributor request packet: `maintainers/EXTERNAL-FIELD-REPORT-REQUEST.md`

Before using a beta label, collect at least two external redacted reports that
exercise current JSON/SARIF output with real downstream consumers or real MCP
client setup shapes. A useful report includes:

- config-only MCPAudit output and version;
- client names and approximate server counts;
- config-health finding types and status counts;
- whether Python, Node, dashboard, SARIF, or CI consumers parsed the report;
- permission to turn the redacted shape into a public fixture.

Turn accepted reports into the smallest fixture that preserves the observed
shape. Keep connected-scan metadata, proprietary prompt/resource text, and
security-sensitive false negatives out of public issues unless private
disclosure has already cleared them.

Open tracking issues:

- first external report: <https://github.com/saagpatel/MCPAudit/issues/83>
- second external report: <https://github.com/saagpatel/MCPAudit/issues/84>
- fixture conversion and beta decision:
  <https://github.com/saagpatel/MCPAudit/issues/85>

Use `maintainers/EXTERNAL-FIELD-REPORT-REQUEST.md` when asking external users to
submit reports. It contains the copy-paste request, redaction checklist, and
maintainer triage checklist.

### Stale Pin Cleanup

Completed issue: <https://github.com/saagpatel/MCPAudit/issues/60>

Up to 3.x `pin --clear-stale --apply` removed all stale pins together. From 4.0.0 on
`pin --clear-stale` only lists them with the command that removes each, because no
comparison tells for certain which pins nobody needs. Future cleanup feedback should
include:

- the number of stale pinned servers and how often they occur;
- why `pin --stale` plus `pin --clear <server>` is too cumbersome;
- how a command could know for certain that a pin is no longer needed.

## Redaction Rules

Never ask users to paste credential values. Keep only env var key names when
they are needed to reproduce config inference. Redact usernames, private paths,
private URLs, internal hostnames, customer names, workspace names, and
proprietary prompt/resource text before a fixture is committed.

Security-sensitive false negatives should use private disclosure in
`SECURITY.md` instead of a public issue.

## Done Criteria

A feedback item is closed when the new fixture fails before the fix, passes after
the fix, and the changelog explains any user-visible behavior change.
