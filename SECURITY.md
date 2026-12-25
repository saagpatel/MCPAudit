# Security Policy

## Experimental fixture enforcement

The `lab enforcement-fixture` commands are a program-owned synthetic compatibility
harness, not a production enforcement gateway. They are exact-pinned to
the `mcpaudit-fixture-gateway-v1` adapter contract version `1.0.0`, reject
unsupported translation, and may write only to explicitly named fixture-state
directories whose basename starts with `mcpaudit-enforcement-fixture-` and
whose ownership marker is valid.
Managed state and temporary paths may not be symlinks. Apply and rollback use a
persistent program-owned fixture lock; processes that ignore that lock remain
outside the harness guarantee. Do not point these commands at normal MCP
configuration or treat their proof as authority for a real server. See
`docs/labs/EVIDENCE-ENFORCEMENT-THREAT-MODEL.md`.

## Experimental Agent UI contract audit

The `lab agent-ui` commands accept only program-owned synthetic MCP Apps/OpenAI
metadata fixtures and A2UI v0.9 JSONL fixtures. They do not read widget HTML or
JavaScript, contact an MCP server, call tools, fetch resources or catalogs,
authenticate, install plugins, or process real user data. Symlink inputs are
rejected; fixture bytes are read from one identity-checked descriptor with a
post-read size bound; report outputs cannot alias each other or the input; and
no-force output commit is descriptor-bound and atomic create-if-absent.
Generic JSON nesting and A2UI traversal are bounded; duplicate JSON keys and
same-update component IDs are invalid; missing or unknown approval provenance,
out-of-domain evidence states, contradictory standard/OpenAI metadata, malformed
HTTPS authorities, and unsupported protocol or host constructs produce
`UNKNOWN`. Supported contradictions already established in an A2UI lifecycle
cannot be erased by replacement or surface deletion.

A passing fixture report proves only internal consistency for the supported
static contract. It does not prove host sandboxing, CSP enforcement, transport
integrity, authorization, renderer behavior, interoperability, or real-workflow
safety. See `docs/labs/AGENT-UI-CONTRACT-AUDITOR.md`.

## Experimental OAuth transcript audit

The `lab oauth-transcript` commands accept only strict, program-owned synthetic
fixtures with conspicuous redaction markers and reserved `.example` URLs. They
do not read environment files, browser data, OAuth stores, keychains, cookies,
private logs, raw transcripts, or credential-bearing configuration. They do not
perform HTTP, DNS, browser, OAuth, MCP, account, token, or authorization
operations. URLs and redirects in fixtures are never followed.

Secret-bearing fields accept only `<redacted>` and synthetic client markers.
Credential-looking values and attacker-chosen validation field names are
rejected without reflection. Duplicate keys,
symlinks, URL user information, fragments, unsupported hosts, excessive input,
excessive JSON depth, excessive metadata documents, excessive observations, and
excessive redirect counts are rejected. Findings contain semantic binding
summaries rather than input URLs or query/body values.

A passing report proves only that the supplied synthetic transcript satisfies
the implemented observable bindings. Audience evidence is supplied evidence,
not signature or introspection validation. The auditor does not prove PKCE,
client-authentication strength, IdP integrity, consent, live authorization, or
production security. See `docs/labs/OAUTH-TRANSCRIPT-AUDITOR.md`.

## Experimental authorization posture adoption

The `lab authorization-posture` commands accept one strict, bounded
`McpAuthorizationPostureV1` JSON artifact. They do not fetch its URLs, resolve
DNS, contact the Registry, authorization server, identity provider, or MCP
endpoint, read credential stores, authenticate, run OAuth, start a scan, or
change a trust grade. Inputs must preserve the producer's fixed GET-only,
credential-free, no-proxy, no-redirect, address-pinned, public-address-only,
no-mutation boundary and its all-false authority claims.

Symlinks, duplicate keys, non-finite values, excessive bytes, nesting or nodes,
unknown fields, type coercion, malformed HTTPS authorities, incompatible
versions, widened capability or claim fields, and inconsistent resource,
issuer, metadata, or state bindings are rejected without reflecting untrusted
values. Output writes use the existing descriptor-bound atomic no-clobber path.

The input digest proves local byte identity only. Input provenance, freshness,
and remote authority stay explicitly unverified or producer-asserted. A
policy-review-only report does not authenticate the producer, establish current
applicability, prove Registry authority or remote metadata, authorize access,
provide credentials, prove runtime security, or establish production safety.
See `docs/labs/AUTHORIZATION-POSTURE-ADOPTION.md`.

MCPAudit is itself a security tool. This document covers two distinct concerns:

1. How to report vulnerabilities **in MCPAudit** (the auditor tool itself)
2. MCPAudit's **threat model** — what it does and does not protect against

---

## Reporting a vulnerability in MCPAudit

**Please do not open a public GitHub issue for security vulnerabilities.**

Use [GitHub Security Advisories](https://github.com/saagpatel/MCPAudit/security/advisories/new) to report privately. This allows coordinated disclosure before a fix is published.

Include in your report:

- A description of the vulnerability and its impact
- Steps to reproduce (config snippet, command invoked, observed vs. expected behavior)
- The MCPAudit version (`mcp-audit --version`) and Python version
- Whether the vulnerability requires a malicious MCP config to trigger, or if it can be triggered by a benign config

We aim to acknowledge reports within **72 hours** and provide an initial assessment within **7 days**.

---

## Threat model

Understanding what MCPAudit does and does not do is important for evaluating its security properties.

### What MCPAudit does

- Reads local MCP server configuration files (e.g., `claude_desktop_config.json`, Cursor/VS Code equivalents)
- Bare `mcp-audit` and `check` review configs statically. Legacy `scan` never connects; it refuses connecting forms with exit 2. `check --connect --server CLIENT:SCOPE:NAME` connects to the one server you name, also when it comes from a project config: naming it is the permission. `check --connect-all` connects to workstation servers, and to project servers only with `--connect-project-configs`. `pin` and `watch` connect to workstation servers by default (`watch --skip-connect` does not). `serve` lookup tools connect only when a call says `connect=true`
- For stdio servers, starts the configured server command with timeout guards; for HTTP/SSE servers, opens a client connection to the configured URL
- Scores permission risk and flags potential prompt injection patterns in tool, prompt, and resource text
- Detects schema drift across capability declarations with `mcp-audit pin` and `check --pin-check`
- `mcp-audit trust` (experimental) looks a server up in the MCP Registry, npm or PyPI and runs third-party packages in throwaway containers without host mounts, your environment or credentials. Proxy settings of the container client, which can hold a password, are overridden as empty. The install container has normal network access; the run container has none, and its outbound requests end in a local sinkhole that records them (IPv6 may be blocked without being recorded). Only tools declared read-only, plus any you name with `--safe-tool`, can be called, with synthetic inputs, and only if they pass the safety checks and fit the call budget. Package install scripts are off unless you pass `--allow-install-scripts`, which lets package code run during the networked install. Remote servers are contacted from outside: their tools are listed, never called
- Supports `--skip-connect` for config-only review when you do not want MCPAudit to spawn or connect to audited servers

### What MCPAudit does not do

- Ordinary connected scans enumerate metadata without calling audited tools; the opt-in bounded canary can exercise eligible tools, on HTTP and SSE servers too, and `trust` can call tools declared read-only or named with `--safe-tool` inside its container. `--canary-observe` confines and observes canary calls of local stdio servers only
- MCPAudit does not exfiltrate config data. `--verify-artifacts` and `--download-artifacts` ask npm or PyPI about packages named in your configs, so those registries see the package names and versions
- MCPAudit does not modify MCP configs during scans
- `mcp-audit serve --install` is an explicit setup command that writes an MCPAudit server entry to detected Claude config files
- Optional LLM analysis sends selected metadata to a third-party API. Connected HTTP scans also make a credential-free authorization probe and may review bounded public authorization metadata
- The `watch` mode monitors local config file changes using `watchfiles`; each re-scan follows the selected scan mode, so use `watch --skip-connect` for config-only watching

### Trust boundary

MCPAudit reads config files from your local filesystem. It trusts that the config files it reads are your own. A scenario where an attacker can write to your MCP config directory is outside MCPAudit's threat model — at that point, the attacker already has local file write access.

### Prompt injection in MCPAudit's own output

MCPAudit parses and displays content from MCP server configs and MCP server metadata, including tool descriptions that may be attacker-controlled. If a malicious MCP server is installed, its tool descriptions could contain content designed to manipulate AI assistants that consume MCPAudit's output. Terminal controls and markup are handled for display, and credential redaction traverses typed reports structurally with pattern matching as a fallback for free text; these protections do not make metadata safe instructions. Since 2.12, argv elements are withheld whole when an inline secret assignment exposed by any reading would otherwise leave part of its value visible, and terminated OSC 8 hyperlinks use URL redaction for the URI and free-text detection for link text. Densely escaped fields retain conservative withholding to bound detection work. Users should treat MCPAudit's output as untrusted data when piping it to AI systems.

### LLM mode (`--llm-analysis`)

When the optional `anthropic` dependency is installed and `--llm-analysis` is used, MCPAudit sends selected tool names, descriptions, and parameter names to the Anthropic API for permission classification. In this mode, content from audited MCP server configs is transmitted over the network to a third-party service. Do not use `--llm-analysis` if your MCP configs contain sensitive information (API keys in args, internal hostnames, etc.).

MCP server metadata remains untrusted at this boundary. Classification
instructions are sent in the provider's system field; server-controlled names,
descriptions, and parameter names are encoded as a versioned JSON data envelope
and addressed by opaque tool IDs. Metadata that trips the deterministic
injection detector is not sent to the model. A refusal, provider error,
malformed response, unknown category, duplicate or omitted tool ID, or
unresolved parse produces an explicit `UNKNOWN` LLM-analysis status and admits
no model findings. Deterministic findings remain authoritative and are never
removed by LLM output.

JSON and SARIF permission findings preserve `source_trust`, analyzer/model
provenance, and `analysis_status`. Each server audit also carries the versioned
`llm_analysis` summary when the option was requested. Consumers must treat
`UNKNOWN` as missing coverage, not as a clean result.

### Proof Before Action

`proof-before-action` compares a declared boundary with observations from a
disposable Docker execution and emits a versioned offline evidence capsule.
Verification binds the staged subject, producer revision, deterministic report
projection, and an independently supplied root hash.

Its result is evidence about the declared and observed surfaces, not a general
sandbox or safety guarantee. Unknown, stale, masked, unmatched, incomplete,
unobservable, dirty, or authority-unverified evidence remains non-authoritative
and cannot become a passing safety claim.

The observation-v2 observer emits stable machine-readable `unknown` receipts for transient
create-delete/write-restore attempts, no-delta SQLite queries or transactions,
requested network destinations or hostnames, and filesystem or abstract
Unix-domain sockets. It does not prove those surfaces observed, blocked, or
safe. Missing or unresolved attempt receipts are non-passing, and v2 does not
accept a producer's unsupported observed/blocked claim as proof.

Historical observation/capsule/index v1 bundles remain verifiable under their
original comparison and offline-report semantics. They are not reinterpreted as
v2 attempt evidence, and new observations cannot emit the v1 contract.

The observer also does not prove host-kernel isolation or safety outside the
declared surfaces. A valid capsule does not prove that an operator independently
obtained the root hash; callers must supply and protect that trust input
themselves. See
[`maintainers/SECURITY-REVIEW.md`](maintainers/SECURITY-REVIEW.md) for the detailed boundary.

---

## Supported versions

| Version | Supported |
|---------|-----------|
| 4.x | Yes |
| 3.x | Yes |
| 2.x | Security fixes only, until 2027-03-01 |
| 1.x and earlier | No |
| Pre-release builds (alpha/beta/RC) | No |

---

## Acknowledgements

We appreciate responsible disclosure. Reporters of valid vulnerabilities will be credited in the release notes unless they prefer to remain anonymous.
