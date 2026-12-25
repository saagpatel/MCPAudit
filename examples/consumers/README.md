# Output Consumer Examples

These examples show how downstream tools can parse MCPAudit JSON reports without
depending on every field staying fixed forever.

The examples:

- tolerate unknown fields;
- treat `risk_score.composite` as the stable tool-centered score;
- treat `non_tool_risk` as optional additive prompt/resource metadata;
- treat `config_health_findings` as optional additive config metadata;
- summarize config-health findings by severity for each server;
- route findings by `target_type` and `target_name`.

Run them against any JSON report:

```bash
# Reads one made-up config file and connects to nothing.
mcp-audit check --config examples/sandbox/fixtures/synthetic-mcp-config.json --output-json mcp-audit.json
python examples/consumers/parse_report.py mcp-audit.json
python examples/consumers/dashboard_summary.py mcp-audit.json
node examples/consumers/parse-report.mjs mcp-audit.json
```

For a report on live servers, use the same command with your own reviewed config
file and `--connect-all --inject-check`. That starts or contacts the servers in
the file. A project config such as `.mcp.json` or `.cursor/mcp.json` also needs
`--connect-project-configs`; without it the report shows
`project_config_not_connected` and holds no live observations.

You can also try the dashboard example against the checked-in status-page style
fixture:

```bash
python examples/consumers/dashboard_summary.py tests/fixtures/reports/dashboard_status_report.json
```

The dashboard summary includes status counts, max tool and non-tool risk,
policy failure count, config-health counts, and an `attention` list for servers
that need review. The parsing scripts print compact JSON summaries that are
safe to feed into a CI step or dashboard.
