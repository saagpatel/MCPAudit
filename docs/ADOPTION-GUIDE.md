# Adoption Guide

Use MCPAudit in the smallest mode that answers your current question. Start
with config-only review, then move to connected scans and policy gates after you
are comfortable with the configured MCP servers.

For a complete staged path from first inventory through CI gating, see
`maintainers/GOLDEN-ROLLOUT.md`.

## Local Personal Audit

Start without spawning or contacting servers:

```bash
uvx --from mcp-audits mcp-audit discover
uvx --from mcp-audits mcp-audit check --include-discovered
```

When you are ready to inspect live MCP metadata, run a connected review:

```bash
mcp-audit check --include-discovered --connect-all --inject-check
```

This starts the local servers in this machine's own client configs and contacts
the remote ones. Use it only for a server set you have reviewed. Servers from a
project's config are read but not connected, unless you add
`--connect-project-configs`; each one is reported as `project_config_not_connected`.

To audit one explicit config file without also reviewing workstation-discovered
configs, pass `--config` alone:

```bash
mcp-audit check --config ./mcp.json --connect-all --inject-check
```

Review prompt/resource findings separately from the composite score. They are
visible in reports and policy gates. Current releases also feed the additive
`non_tool_risk` field, but they do not change `risk_score.composite`.
Review config-health findings before turning on policy gates for remote
endpoints, shell-wrapper launches, deprecated transports, missing command paths,
project/global name conflicts, conflicting command or URL definitions,
package-runner launches, or duplicated server names.

## Team CI Policy Gate

Use a local policy file and keep reports even when the gate fails. Point the
gate at the repo's own reviewed config file. It then connects to the servers in
that file and to nothing else. `--include-discovered --connect-all` is not a
repo gate: it connects to servers from the runner user's own configs, and only
reads the repo's project config.

If the reviewed file is itself a project config, such as `.mcp.json` or
`.cursor/mcp.json`, add `--connect-project-configs`. Without it the gate only
reads that file and reports `project_config_not_connected`.

```bash
mcp-audit check --config ./mcp.json --connect-all \
  --output-json mcp-audit.json \
  --policy examples/policies/balanced-team-ci.yaml
```

Exit code `2` after the review means it completed and report artifacts were written, but
the local policy failed.

Use `fail_on.config_health` when CI should fail on config setup findings:

```yaml
fail_on:
  config_health: medium
servers:
  github:
    fail_on:
      config_health: high
```

A complete JSON-plus-policy workflow example is available at
`examples/ci/generic-json-policy.yml`.

For a config-only gate focused on setup health, start from
`examples/ci/config-health-policy.yml`.

For stricter rollout, start from
`examples/policies/reviewed-local-workstation.yaml` or
`examples/policies/approved-servers-ci.yaml`. For browser-automation-heavy
MCP setups, start from `examples/policies/browser-automation-ci.yaml`.
The policy pack guide in `examples/policies/README.md` explains the intended
audience for each profile.

## GitHub Code Scanning

Export SARIF and upload it with GitHub's SARIF action:

```yaml
- name: Audit MCP servers
  # Connects to the servers in this reviewed file, and to nothing else.
  run: mcp-audit check --config ./mcp.json --connect-all --inject-check --sarif mcp-audit.sarif
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: mcp-audit.sarif
    category: mcp-audit
```

Use `check --include-discovered --sarif mcp-audit.sarif` for config-only CI where
starting local MCP servers is not appropriate.

A complete GitHub code-scanning workflow example is available at
`examples/ci/github-code-scanning.yml`.

## GitHub Action (one-line)

For the turnkey path, use the composite action published from this repo
instead of hand-assembling install + scan + upload steps:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v6
  - uses: saagpatel/MCPAudit@v3.0.0
    with:
      args: --inject-check --ssrf-check --trifecta-check
      # sarif defaults to mcp-audit.sarif and uploads to code scanning
      # policy: examples/policies/balanced-team-ci.yaml  # gate the build (exit 2)
```

The action runs config-only by default (`skip-connect: "true"`), writes SARIF,
and uploads it to GitHub code scanning when `upload-sarif` is `true` (the
default). A failing `policy` makes the action exit `2` after the report is
written and uploaded, so the gate is enforced without losing the report.
Inputs are passed to the underlying command through environment variables, not
interpolated into the shell, so crafted input values cannot inject commands.

Available inputs: `version`, `args`, `skip-connect`, `clients`, `config`,
`policy`, `sarif`, `json`, `upload-sarif`, `sarif-category`,
`working-directory`. Outputs:
`sarif-file`, `json-file`, `exit-code`.

For a generator-to-auditor CI demo, see `examples/ci/forge-then-audit.yml`.
That workflow scaffolds a no-LLM mcpforge fixture, validates it, scans the
generated `config.json` in config-only mode, uploads SARIF to code scanning,
and preserves the validation, JSON, and SARIF artifacts for review.

## Pre-commit Hook

The hook triggers when a repo-local `.mcp.json` or `.vscode/mcp.json` changes
and checks discovered workstation/project configs. From 2.12, its entry is
`mcp-audit check --include-discovered --inject-check`. It is static (it never
spawns or connects to servers). Published 2.11 refs retain the legacy entry:

```yaml
repos:
  - repo: https://github.com/saagpatel/MCPAudit
    rev: v3.0.0
    hooks:
      - id: mcp-audit
```

The [CI guide](guides/ci.md#command-grammar-and-release-tags) records the Action
grammar, exact release tag policy, and security-only backports for the package,
Action and hook through 120 calendar days after 3.0.0.

## Pin Baselines

Use pins after a server set is reviewed:

```bash
mcp-audit pin
mcp-audit check --include-discovered --connect-all --pin-check
mcp-audit pin --refresh github
mcp-audit pin --refresh github --apply
```

The `check --include-discovered --connect-all` line starts or contacts every
server in this machine's own client configs, so run it only for a reviewed
server set.

Use `mcp-audit pin --clear <server>` only when the server was intentionally
removed from MCP client configuration.

Run `mcp-audit pin --stale` during routine maintenance to find pin baselines for
servers that are no longer present in discovered MCP configs. See
`maintainers/PIN-MAINTENANCE.md` for the local helper script and scheduled CI example.

## Output Consumers

For JSON consumers, treat `risk_score.composite` as the stable tool-centered
score and `non_tool_risk` as optional prompt/resource triage metadata:

```bash
jq '.audits[] | {
  server: .server.name,
  tool_risk: .risk_score.composite,
  non_tool_risk: (.non_tool_risk.composite // 0)
}' mcp-audit.json
```

See historical `archive/1.1-ADOPTION.md` parsing examples from the original
`non_tool_risk` rollout, and `examples/schemas/audit-report.schema.json`
for the generated JSON Schema.
Runnable Python and Node consumer examples live in `examples/consumers/`.
