# Policy Pack

These starter policies are intended to be copied and edited. They are examples,
not a universal security baseline.

| Policy | Audience | Default posture |
|--------|----------|-----------------|
| `local-review.yaml` | Solo workstation exploration | Light gate for high severity, injection, and high config-health findings. |
| `balanced-team-ci.yaml` | Team CI adoption | Blocks high permission findings, medium injection and config-health findings, drift, and unpinned reviewed servers. |
| `reviewed-local-workstation.yaml` | Reviewed developer machines | Requires pins for known local servers and blocks high-risk tool behavior. |
| `approved-servers-ci.yaml` | Reviewed server allowlists | Allows only named servers and requires selected pin baselines. |
| `ci-strict.yaml` | Strict reviewed CI | Fails on medium-or-higher findings, drift, and denied destructive behavior. |
| `browser-automation-ci.yaml` | Browser automation MCP servers | Allows expected browser network behavior while blocking shell/destructive behavior. |
| `ssrf-aware-ci.yaml` | Teams gating SSRF-prone servers | Adds an opt-in `fail_on.ssrf` gate (global high, per-server medium) on top of the usual permission/injection bars. Requires `--ssrf-check`. |
| `egress.yaml` | Teams controlling *where* servers send data | Adds an opt-in `fail_on.egress` gate for destinations outside the allowlist (MCP040), unbounded caller-controlled targets (MCP041), and the trusted-destination residual (MCP042 — the Cowork lesson). Configures the detector via `egress_allowlist` / `multi_tenant_hosts`. Requires `--egress-check`. |
| `trifecta-aware-ci.yaml` | Teams gating lethal-trifecta servers | Adds an opt-in `fail_on.trifecta` gate for per-server (HIGH/MCP013) and fleet-level advisory (MEDIUM/MCP014) findings. Requires `--trifecta-check`. |
| `shadowing-aware-ci.yaml` | Teams gating tool-name shadowing | Adds an opt-in `fail_on.shadowing` gate for exact (MCP015), normalised (MCP016), and homoglyph (MCP017) cross-server tool-name collisions. Requires `--shadow-check`. |
| `escalation-aware-ci.yaml` | Teams gating capability rug-pulls vs a pin baseline | Adds an opt-in `fail_on.escalation` gate for capability gains (MCP018) and description-injection gains (MCP019) since the approved pin. Requires `--escalation-check` and an existing `mcp-audit pin` baseline. |
| `provenance-aware-ci.yaml` | Teams gating supply-chain / launch-config drift | Adds an opt-in `fail_on.provenance` gate for command/transport (MCP020), args/version + dangerous-flag (MCP021), URL/endpoint (MCP022), and credential-key-set (MCP023) changes vs the pin baseline. Requires `--provenance-check` and an existing `mcp-audit pin` baseline. |
| `integrity-aware-ci.yaml` | Teams gating on-disk launch-artifact substitution | Adds an opt-in `fail_on.integrity` gate for launch-artifact hash drift (MCP024 — HIGH on byte change, MEDIUM when the pinned file is gone) vs the pin baseline. Requires `--integrity-check` and an existing `mcp-audit pin` baseline. |
| `package-verify-ci.yaml` | Teams gating registry package tampering (network) | Adds an opt-in `fail_on.package_verify` gate for registry-published hash drift (MCP025 — HIGH on republish/tampering, MEDIUM when unverifiable) of pinned `package@version`. Requires `--verify-artifacts` and a baseline captured with `mcp-audit pin --verify-artifacts`. |

## Selection Guide

To try a policy without connecting to anything, point `check` at one config file,
for example `mcp-audit check --config ./mcp.json --policy examples/policies/local-review.yaml`.
The commands below connect to servers; each says so beside the command. Servers
from project configs are read but not connected, unless you add
`--connect-project-configs`. In CI, replace `--include-discovered` with
`--config ./mcp.json`, so that only the servers in the repo's reviewed file run.
A reviewed `.mcp.json` or `.cursor/mcp.json` is a project config too and needs
`--connect-project-configs`.

Use `local-review.yaml` for an initial workstation pass:

```bash
# Starts or contacts every server in this machine's own client configs.
mcp-audit check --include-discovered --connect-all --inject-check --output-json mcp-audit.json --policy examples/policies/local-review.yaml
```

Use `balanced-team-ci.yaml` when the team is still learning the server set:

```bash
# Starts or contacts every server in this machine's own client configs.
mcp-audit check --include-discovered --connect-all --inject-check --pin-check --output-json mcp-audit.json --policy examples/policies/balanced-team-ci.yaml
```

Use `approved-servers-ci.yaml` or `ci-strict.yaml` after the allowed server set
and pin baselines are reviewed.

Use `ssrf-aware-ci.yaml` when you want to fail CI on SSRF-prone servers — tools
or resources whose interface lets a caller steer a server-side request target.
Run the scan with `--ssrf-check` so SSRF findings are produced:

```bash
# Starts or contacts every server in this machine's own client configs.
mcp-audit check --include-discovered --connect-all --ssrf-check --output-json mcp-audit.json --policy examples/policies/ssrf-aware-ci.yaml
```

Use `egress.yaml` when you want to fail CI on *where* servers can send data —
destinations outside your allowlist, unbounded caller-controlled targets, and the
trusted-but-multi-tenant residual:

```bash
# Starts or contacts every server in this machine's own client configs.
mcp-audit check --include-discovered --connect-all --egress-check --output-json mcp-audit.json --policy examples/policies/egress.yaml
```

Use `trifecta-aware-ci.yaml` when you want to fail CI on servers (or fleets)
that assemble the lethal-trifecta attack surface. Run with `--trifecta-check`:

```bash
# Starts or contacts every server in this machine's own client configs.
mcp-audit check --include-discovered --connect-all --trifecta-check --output-json mcp-audit.json --policy examples/policies/trifecta-aware-ci.yaml
```

Use `shadowing-aware-ci.yaml` when you want to fail CI if any two servers
expose colliding tool names (exact, case/separator-normalised, or homoglyph).
Run with `--shadow-check`:

```bash
# Starts or contacts every server in this machine's own client configs.
mcp-audit check --include-discovered --connect-all --shadow-check --output-json mcp-audit.json --policy examples/policies/shadowing-aware-ci.yaml
```

Use `escalation-aware-ci.yaml` to fail CI when a previously-pinned tool gains a
dangerous capability or its description gains injection patterns (a "rug pull").
Capture a baseline once with `mcp-audit pin`, then run with `--escalation-check`:

```bash
mcp-audit pin
# Starts or contacts every server in this machine's own client configs.
mcp-audit check --include-discovered --connect-all --escalation-check --output-json mcp-audit.json --policy examples/policies/escalation-aware-ci.yaml
```

Use `provenance-aware-ci.yaml` to fail CI when a server's launch configuration
drifts from its pinned baseline — a swapped binary, a floated package version, a
newly added dangerous flag, a changed endpoint, or a new credential key. Capture
a baseline once with `mcp-audit pin`, then run with `--provenance-check`:

```bash
mcp-audit pin
mcp-audit check --include-discovered --provenance-check --output-json mcp-audit.json --policy examples/policies/provenance-aware-ci.yaml
```

Use `integrity-aware-ci.yaml` to fail CI when the on-disk artifact a server
launches (its resolved command binary or a local script arg) has different bytes
than the pinned baseline — the command string can stay identical while the file
it runs is swapped. Capture a baseline once with `mcp-audit pin`, then run with
`--integrity-check`:

```bash
mcp-audit pin
mcp-audit check --include-discovered --integrity-check --output-json mcp-audit.json --policy examples/policies/integrity-aware-ci.yaml
```

Use `package-verify-ci.yaml` to fail CI when the registry-published hash for a
pinned `package@version` (npm/PyPI) changes — a republish-in-place / upstream
tampering signal the on-disk check can't see for `npx`/`uvx` launches. This
contacts the registry. Capture a baseline once with `mcp-audit pin
--verify-artifacts`, then run with `--verify-artifacts`:

```bash
mcp-audit pin --verify-artifacts
mcp-audit check --include-discovered --verify-artifacts --output-json mcp-audit.json --policy examples/policies/package-verify-ci.yaml
```

## Scoring And Config-Health Note

These policies gate on concrete findings, pin coverage, drift, and tool
composite risk. They may also gate on structured config-health findings with
`fail_on.config_health`. They intentionally do not gate directly on
`non_tool_risk` yet. Treat `non_tool_risk` as a triage signal until more
real-world calibration data is available.
