# SSRF Detection

`mcp-audit check --ssrf-check` flags MCP tools and resources whose interface lets
a caller steer where the **server** makes an outbound request — the classic
server-side request forgery (SSRF) primitive that can reach internal services,
link-local addresses, or cloud metadata endpoints.

This check is **static and schema-derived**. It never issues a network request,
never connects to a flagged target, and never reads a credential value. A finding
describes an *interface shape*, not a proven exploit: it tells you "this tool
accepts a caller-controllable fetch target and you should confirm the server
validates it," not "this server is vulnerable."

Like prompt-injection findings, SSRF findings are **additive and opt-in**. They do
not change `risk_score.composite`, they only appear when `--ssrf-check` is passed,
and they are gated in policy only through the dedicated `fail_on.ssrf` key.

## What it flags

SSRF detection reasons over two surfaces.

### Tools (from `input_schema` + name/description)

A parameter is treated as a **URL-shaped** input when its name contains a URL
token (`url`, `uri`, `endpoint`, `webhook`, `callback`, `href`) or its JSON Schema
`format` is a URL format (`uri`, `url`, `iri`, `uri-reference`, `uri-template`).
A parameter is treated as a weaker **host/address** input when its name contains a
host token (`host`, `hostname`, `domain`, `ip`, `proxy`, `upstream`).

A **fetch verb** is detected when the tool name or description contains a
server-side request root such as `fetch`, `curl`, `wget`, `download`,
`proxy`, `crawl`, `scrape`, `ping`, `probe`, `resolve`, `retrieve`, or `visit`.
`http` and `request` are deliberately not fetch verbs: they appear in most
network tool descriptions and would raise nearly every URL-parameter finding to
high.

Parameter names, tool names and descriptions are tokenized as written, where
any non-alphanumeric character (an invisible one included) breaks a word, and
again after folding NFKC compatibility forms (fullwidth letters) and the
curated confusable lookalikes to ASCII, reading each invisible codepoint
(zero-width, word joiner, BOM, soft hyphen, tag characters, variation
selectors) both as a word break and as nothing. A word that contains an
invisible codepoint is treated as adversarial: the URL and host tokens and the
fetch-verb roots are also matched as substrings of its folded, invisible-free
skeleton, so `u\u200brl`, `target\u200bu\u200brlValue`, `target\u200bｕｒｌ`
and `Please\u200bf\u200betchsomething` are all caught. The cost is extra hits
on such words (`gho\u200bst` counts as a host parameter, where `ghost` does
not); words without invisible codepoints keep exact-token matching. Evidence still names the raw parameter, with
invisible codepoints shown as `‹U+200B›`. Invisible codepoints and mixed-script
confusables also raise `OBFUSCATED_METADATA`; fullwidth compatibility forms
alone do not.

At most one finding is emitted per tool, at the highest applicable severity:

| Severity | Pattern | Condition |
|----------|---------|-----------|
| high | `url_param_with_fetch_verb` | URL-shaped param **and** a fetch verb |
| medium | `url_param` | URL-shaped param, no fetch verb |
| medium | `host_param_with_fetch_verb` | host/address param **and** a fetch verb |
| low | `host_param` | host/address param only |

### Resources (from the resource URI)

A remote-scheme URI that contains an RFC-6570-style template variable (`{...}`) is
flagged. Remote schemes cover web and websocket (`http`, `https`, `ws`, `wss`),
git (`git`, `github`), cloud storage (`s3`, `gs`, `az`, `azure`), and databases
(`mongodb`, `mysql`, `postgres`, `postgresql`, `redis`) — a caller-templated
database, cache, or bucket host can point the server at an internal or
attacker-controlled endpoint just as a templated web host can:

| Severity | Pattern | Condition |
|----------|---------|-----------|
| high | `remote_uri_host_template` | the template variable sits in the host authority (`https://{host}/...`) |
| low | `remote_uri_path_template` | the template variable is path-only on a fixed remote host (`https://api.example.com/{path}`) |

Fixed remote URIs, local schemes (`file:`), out-of-scope schemes (e.g. `ftp:`),
and template variables confined to userinfo (e.g. a templated credential on a
fixed host) are not flagged.

The npm-style shorthand `github:owner/repo` has no `//` authority; its host is
github.com, so `github:owner/{repo}` is a `remote_uri_path_template` (low), the
same as `https://github.com/owner/{repo}`. SSRF allowlisting and egress resolve it
to github.com too, so `--ssrf-allowlist github.com` suppresses it and egress
reports a fixed github.com destination rather than unbounded egress. Only a clean
shorthand gets the implied host: after the tab, CR and LF characters a URI parser
drops, it must have no authority and no `//` or backslash anywhere. So
`github:\n//{host}/repo`, whose authority is `{host}`, stays a high
`remote_uri_host_template` that allowlisting cannot suppress.

Only resource findings have a fixed host. A tool finding is always
caller-controlled, whatever the tool is called: a tool named `github:fetch` or
`https://trusted.example/fetch` that takes a URL is never suppressed by
`--ssrf-allowlist` and is always unbounded egress.

## What it deliberately does not flag

To stay low-noise, the check does **not** flag a tool merely because it touches the
network. A search tool, a "create repository" tool, or a "fetch latest news" tool
with no caller-controllable target produces no SSRF finding even though it has
network capability — that signal already lives in the `network` permission
(`MCP003`). SSRF is specifically the *caller-steers-the-destination* shape.

## Output

- **Rule IDs:** `MCP011` (high) and `MCP012` (medium/low), stable in SARIF.
- **Terminal:** an "SSRF Warnings" section listing server, target, type, severity,
  pattern, evidence, and suggested action.
- **JSON:** each `ServerAudit` carries an additive `ssrf_findings` list. Each
  finding has `target_type`, `target_name`, `severity`, `pattern_name`,
  `evidence`, `description`, plus computed `rule_id`, `title`, and `remediation`.
- **SARIF:** `MCP011`/`MCP012` results with `level` `error`/`warning`/`note` by
  severity, and the same stable-fingerprint scheme used by other findings.

## Policy gating

SSRF is opt-in in policy. The broad `fail_on.severity` shortcut does **not** gate
SSRF, so existing policy files keep their behavior. To enforce it, add the
dedicated key (globally or per server):

```yaml
fail_on:
  ssrf: high   # fail the scan on any high-severity SSRF finding

servers:
  webproxy:
    fail_on:
      ssrf: medium
```

## Example

```bash
# Starts every server configured on this machine (on a CI runner: only the repo's own config).
#
# Flag SSRF-prone tools/resources, write JSON + SARIF, gate in CI
mcp-audit check --include-discovered --connect-all --ssrf-check --output-json audit.json --sarif audit.sarif --policy policy.yaml
```
