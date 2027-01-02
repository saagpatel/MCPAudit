# Output Contract

MCPAudit reports are designed for local review and CI ingestion. Keep this
contract stable unless a release note calls out a breaking change.

## Optional labs distribution

The lab and SafeForge Python modules and session/resume corpus live in
`mcp_audit_labs`, installed through `mcp-audits[labs]`. Core help and completion
do not load labs. Invoking a lab, SafeForge, or conformance probe without that
distribution exits 2 with the existing 2.12 install notice, including
`uv tool install mcp-audits-proof` for the standalone Proof command on PATH.
Unrelated import failures still propagate. This package move does not change
lab report fields, report schemas, or the core `schema_version`.

## Legacy scan interceptor (3.0)

`scan` remains registered but is hidden from both top-level help views. It no
longer has a separate execution or rendering path. The frozen option classifier
runs before source reads. `would-silently-shrink` prints its reason and a
shell-quoted replacement command on stderr, labelled **not exact**, then exits
2 without scanning or writing artifacts. For example, bare `scan` suggests
`mcp-audit check --include-discovered --connect-all`, which tries to
start or contact every workstation server of the clients that `scan` read, but no
project, Codex or extension server; the suggestion
requires manual review and is never executed automatically. Unsafe argument
values are withheld from both lines.

`preserved` and explicitly `narrowed` forms print one translation notice on
stderr, then parse and invoke the printed argv through `check`. Their stdout,
artifact writing, validation and exit codes are those of `check`. In particular:

- Terminal output uses check's summary and requested details. Each artifact
  gets its own `Wrote PATH` line using the selected path, rather than scan's
  combined basename list. `--card` uses check's card and sticker output.
  Recheck suggestions use `check`, with explicit connection flags when the
  finding requires a connected review.
- Legacy `--json PATH` is refused with exit 2 and suggests `--output-json PATH`.
  Use `check --json` for JSON-only stdout or `check --output-json PATH` for a
  file. Accepted scan forms retain human-readable stdout.
- Usage validation exits 2; input/output recovery errors exit 1 with check's
  failed stage, recovery, scanned state and written paths. Policy failures
  write requested reports before exit 2. Successful checks exit 0.

The report schemas, `schema_version` and file formats are unchanged. Existing
check source-limit diagnostics and its non-fatal `no_sources_reviewed` warning
also apply to translated scans. See the [migration guide](guides/scan-migration.md).

## Report redaction

Terminal, JSON, SARIF, and HTML consume the credential-redacted typed report
through `AuditReport.redacted()`. Declared report field names and
`schema_version` are unchanged. Redaction does not rescore findings or regroup
the saved review summary.

Launch argv uses element boundaries: secret flags consume their next value,
including a dash-prefixed value, and inline assignments are cut just after the
raw `=` or `:` and withhold everything after it. Complete server URL fields are parsed; userinfo, query values, and
fragments are withheld while endpoint context is retained. Malformed URL
authorities are withheld. Every copy of a server URL (pins, provenance
findings, warnings, probe records, config-health summaries) uses this same
URL-field redaction. In free text, a URL that a quote or angle bracket cuts
short inside its query, fragment, userinfo, or a trailing path assignment is
withheld through the end of its token. A free-text `scheme://X:Y` authority
whose `Y` is not a numeric port is treated as userinfo and `Y` is withheld,
whether or not an `@` follows in the same token. A URL cut by a quote or angle
bracket inside its authority is withheld through its token when the authority
holds such a password, and up to a later `@` that starts a token on the same
line. A free-text `scheme://X` authority followed only by spaces (including
tabs and Unicode spaces) and then `@` is treated as userinfo and `X` is
withheld. Environment and header configuration retain key
names only. Any environment/header maps in arbitrary metadata withhold values.

Dynamic JSON keys and schema property names receive credential redaction too.
If keys collapse to the same redacted text, ordinal suffixes retain all map
entries. Secret-property string literals in defaults, examples, constants, and
enums are withheld recursively. Redacted schemas are display evidence, not
replacement schemas for execution or validation.

Matching uses raw text and a detection-only view with Unicode normalization
(NFKC, invisible removal, curated confusable folding) and terminal-control
removal. Normalized matches map back to raw ranges; the union of both passes
is replaced in the original text. Normalized spelling is never published.
Bytes removed for detection (controls, escape sequences, invisibles) next to a
value belong to that value, and a raw terminator inside a removed escape
sequence does not end it. A value is a run of quoted and unquoted segments;
backslash escapes never end it, and an unterminated quote runs to the end of
the field. Removed bytes may never hide a delimiter: when a removed run holds a
delimiter, ends in a bare two-byte escape, or follows a secret label, text from
the first secret label or URL in that whitespace-free token (or from the start
of an existing replacement there) through the end of the token is withheld.
A removed run may have consumed printable bytes (a CSI or C1 final byte, its
parameters and intermediates, an OSC payload, or the byte after a bare ESC).
Terminated OSC 8 hyperlinks are parsed separately: their URI uses typed URL
redaction (userinfo, query values and fragments), their parameters receive
ordinary text redaction, and their framing is excluded from ordinary text
detection. Link text is detected together with surrounding text, including
labels or values split by hyperlink frames. Safe frames and endpoint spelling
remain in machine-readable text; human-facing control stripping is unchanged.
Both ESC `]` and C1 OSC introducers and BEL, ESC `\` and C1 ST terminators
are recognized. Unterminated or control-bearing OSC 8 frames retain the
conservative escape-reading fallback.
Every other escape sequence in a removed run reads as dropped or as any suffix of
its printable bytes (the sequence may have been meant to end earlier than the
parser ended it). Detection also reads the whole
field with those bytes kept, and reads each whitespace-free token together
with the following tokens up to the next one that is more than escape
sequences and delimiters (so a delimiter an escape supplies may stand alone
between a label and its value), in every combination of its runs' readings. A
value cut off at the end of that window continues through the raw text only
when the quote or backslash that carries it is spelled in retained text and no
escape sequence lies in the rest of the value; when an escape reading or
normalization supplied it, the value is withheld to the end of the field. So every
structural decision (flag, label, delimiter, URL path label, spaced userinfo)
is made over the same readings. A label is judged on its raw bytes, including
adjacent removed runs, and the same judgment applies to free text, URL paths,
argv flags, schema property names and their literals, JSON keys, and pin
snapshots. Suffixes are enumerated up to 64 characters per sequence, so the
cost stays linear in the field. All reading work for one field (labels,
token windows, argv pairing, keys) is charged to one budget proportional to
the field's length before it is done. A label or token whose readings cannot
be enumerated (too many combinations, a longer sequence, too many joined
tokens, or the field's detection budget spent) is ambiguous: the label is treated as secret, and the
token is withheld together with the token after it, which is never less
conservative than enumerating the readings.
Credential values with changed structural delimiters are withheld,
including introduced whitespace or removed escapes. Unmappable matches or uncertain value
boundaries withhold the whole field. URL parsing uses raw input; NFKC changes in
the scheme or authority
(including userinfo) withhold the whole URL. Excerpts whose raw offsets cannot
safely survive normalization are withheld. Server stderr keeps its stricter
policy: withhold every control-bearing line rather than strip controls and reveal
its contents.
Display match offsets are cleared when redaction changes their matched text.
Redaction is idempotent: redacting redacted output returns it unchanged.

Free text still uses best-effort credential patterns; arbitrary unlabeled
secrets are not guaranteed to be recognized. Review reports before sharing.
The separate opt-in identifier pass continues to scrub host, home-directory,
and server identifiers.

## OpenTelemetry integration

Install `mcp-audits[otel]` to use
`mcp_audit.otel.export_report(report, tracer=tracer)`. This library-only
integration emits spans through a caller-supplied OpenTelemetry API tracer;
it does not configure a global provider, collector, credentials, or network
exporter. Install and configure an SDK/exporter separately, and flush it using
its own lifecycle. A no-op or unsampled tracer does not deliver telemetry.

The exporter reads only the result of `AuditReport.redacted()`. Span names
are fixed: `mcp_audit.report`, `mcp_audit.server`, and `mcp_audit.check`.
Server and check spans are children of the report span. The report starts
with an empty context, excluding ambient parent trace state and baggage.
These are export-time spans, not measured scan/check execution durations.

| Span | Attributes |
| --- | --- |
| Report | `mcp_audit.server.count` (audit rows), `mcp_audit.finding.count` (fleet/config/policy findings only) |
| Server | `mcp_audit.server.index` (1-based report-local ordinal), `mcp_audit.connection.state`, `mcp_audit.tool.count`, `mcp_audit.finding.count` |
| Check | `mcp_audit.check.name`, `mcp_audit.coverage.state` |

Report and server spans have one `mcp_audit.finding` event per rule, with
`mcp_audit.rule.id` and `mcp_audit.finding.count`. Suppressed findings remain
included, as in the source report. Fleet/config/policy events stay on the
report span; they are not assigned to a server by name. Known rule IDs are
retained; unknown rule IDs become `unknown`. All known coverage checks have
a span, with missing coverage recorded as `unknown`. Additional coverage
entries have a span labeled `unknown`, without exporting their dynamic key.
Coverage is report-wide; these spans never claim per-server check completion.
Unrecognized connection states also become `unknown`.

No report hostname, server/tool name, endpoint, path, environment/header key,
schema, evidence, warning, coverage reason, or exception text is emitted.
Only fixed vocabulary and counts enter attributes/events. Caller-owned SDK
resources and processors are outside this payload boundary: configure them
without host-identifying resource attributes or enrichment when exporting
these spans. The report JSON shape and `schema_version` remain unchanged.

## Credential-free authorization observations

Eligible connected HTTP scans add `ServerAudit.authorization_probe` and, when
present, `authorization_findings`. Both fields are omitted when absent.
`--skip-connect` scans and project sources without `--connect-project-configs`
never run the probe. `--config-only` only restricts configuration discovery to
the `--config` file; without `--skip-connect` it still connects to HTTP servers
and runs the probe, so use both flags for a scan that makes no requests. The
report `schema_version`, existing findings, numeric scores, and connection status
meanings are unchanged.

The probe makes one `server/discover` POST to the configured endpoint with
program-owned request headers and MCP 2026-07-28 request metadata. It never
accepts configuration header values, credentials, cookies, or session IDs.
Endpoints containing user information, query strings, or fragments are skipped
with an unavailable warning. HTTP endpoints can be probed within the existing
connection authority but produce A12. Probe failure does not establish that
authorization is absent. The observation survives an SDK connection failure.

`authorization_probe` records nullable `status`, `session_id_present` (presence
only), and `jsonrpc_error_code`; `www_authenticate` is an array of parsed Bearer
parameter maps. Every retained parameter passes redaction: `resource_metadata`,
`scope`, and `error` use credential redaction, and other values are withheld.
Raw headers, session values, cookies, and response bodies are never retained.
`warnings` contains fixed reason codes, including blocked/unavailable metadata,
invalid documents, timeout, and byte/fetch limits. `metadata_fetches` records
only the redacted URL, nullable status/body byte count, and a fixed `reason`.
SSE responses are closed after their headers with `probe_stream_not_read`;
their JSON-RPC error code remains unknown.
Any probe warning also adds a report-level `authorization_probe_incomplete`
warning naming the affected server and fixed reason codes. Successful SDK
enumeration retains `connection_status: connected`, but the report warning
prevents a presentation letter grade and is visible in terminal output and HTML.
Both SARIF profiles emit it as a warning-level tool execution notification with
descriptor `MCP-AUTHORIZATION-PROBE-INCOMPLETE` and the structured warning in
`properties`; it is incomplete coverage, not an authorization finding.

On 401, metadata discovery uses HTTPS GET only, no credentials, proxy
environment, redirects, cookies, or mutations; all DNS addresses must be
public and a resolved address is pinned while TLS verifies the original host.
IP literals and localhost metadata hosts are rejected. Limits are 64 KiB per
body, 32 metadata fetch attempts, and 8 advertised authorization servers per
probe, within the existing per-server connection deadline. The connected
probe uses at most half the remaining time, capped at five seconds, reserving time
for SDK enumeration. Completed observations and attempted fetch records survive
probe or SDK timeouts. A challenged metadata URL must remain on the resource
authority, matching the posture producer contract. RFC 9728 path/root and
RFC 8414/OpenID discovery fallbacks are attempted in order; a binding mismatch
stops use of that document.
`WWW-Authenticate` is parsed with an RFC 9110 challenge tokenizer that decodes
each quoted-pair exactly once. Metadata review, including well-known fallback
and the absent-scope finding, runs only when the challenge list parsed
completely and contained at most one `resource_metadata` parameter, inside a
Bearer challenge that began with an auth-param. Multiple field lines are parsed
independently, and empty comma-separated list elements (including leading and
trailing commas) are ignored. Each field line must contain a challenge; parameters
cannot continue a challenge from another line. Anything else emits
`challenge_parse_incomplete` and skips metadata review entirely: an empty field
line, a parameter no challenge owns (before any scheme, after a bare scheme, or
after a token68), a
`resource_metadata` parameter outside a Bearer challenge, a duplicate parameter
name in a Bearer challenge, a repeated `resource_metadata`, a token68 Bearer
challenge, malformed tokens, quoted strings or quoted-pairs, a field value over
8,192 characters, more than 32 parameters in a Bearer challenge, or more than 8
Bearer challenges. Retained parameters are partial evidence and cannot establish
that a metadata advertisement was absent. An empty `resource_metadata` value
produces `challenge_metadata_ambiguous` without falling back to well-known
metadata.

Authorization rules are `MCPAUTH001` (A1, PRM missing, medium), `MCPAUTH002`
(A2, absent scope guidance, low advisory), `MCPAUTH003` (A3, resource mismatch,
medium), `MCPAUTH004` (A4, issuer mismatch, high), `MCPAUTH005` (A5, S256 absent,
medium), `MCPAUTH006` (A6, DCR advertised without CIMD, low), `MCPAUTH007`
(A7, RFC 9207 not advertised, low), and `MCPAUTH012` (A12, non-HTTPS, medium).
Findings carry `rule_id`, `title`, `summary`, `remediation`, `severity`,
`requirement_level=advisory`, `target_type`, `target_name`, and `reference_url`.
They appear in JSON, terminal review actions/details, HTML, and SARIF; medium
maps to SARIF warning and high to error. A1 requires observed 404/410 at every
attempted PRM location; blocked or unavailable fetches are unknown. A2 does not
compare challenge scopes with advertised supported scopes. A6 describes the
advertisement only: pre-registration availability remains unknown. None of
these observations establishes a completed OAuth flow or runtime security.

The authorization posture and OAuth transcript labs use
`mcp-authorization-2026-07-28`; legacy profiles remain accepted. Posture
references may be reordered but must match a supported, profile-bound reference
set with no duplicates or unrecognized URLs. Lab schema versions are unchanged.

## Visible finding suppressions

`AuditReport.suppressed` is an additive array, defaulting to `[]` on legacy
reports. Each record contains `finding_path` (an RFC 6901 JSON Pointer into the
same report), `rule_id`, a redacted nonblank `reason` bounded to 512 characters,
`source` (`config` or `cli`), and nullable `expires` (ISO date).
Original finding arrays, evidence, scores, grades, coverage and warnings retain
their meanings; `schema_version` is unchanged. Total finding counts still include
suppressed findings. Terminal coverage separately counts and lists exceptions.
SARIF and HTML continue to report original findings.

Only core MCP finding IDs except MCP010 are eligible. Saved entries require
exact server/tool selectors (or explicit `"*"`) and a reason. A HIGH one-run
exception without `--ignore-reason` remains active and emits an
`ignore_reason_required` scan warning. Expiry is inclusive through the report's
recorded scan date (normally UTC). Fleet selectors match a single contributor
pair but suppress the whole finding. Policy excludes applied suppressions from
finding-based gates unless top-level `allow_ignores: false`, which rejects them
and evaluates original findings. Coverage, configuration diagnostics, warnings,
policy violations, numeric risk and required pins cannot be suppressed.
See [Suppressing findings](guides/suppressing.md).
Explicit-file `check` and `demo` do not load saved ignore settings unless an
override file or discovery is explicitly selected.

## Finding explanations and explicit sources

Core audit finding records add `reference_url`, pointing to the generated
`docs/findings/index.md` entry for the rule (configuration-health kinds share
the configuration-health entry). Existing finding fields retain their meanings
and `schema_version` is unchanged. The core reference also covers SARIF rules
MCP009 (drift) and MCP010 (local policy).

`ServerConfig.config_source` is an additive nullable field. Explicit `--config`
files set it to `explicit file; parsed as Claude-style config`; discovered
sources and legacy records default to null. The existing `client` identity and
`config_path` are retained. This label describes parser selection, not proof
that a particular client uses that file. Teaching views reuse config-health
findings' existing config paths to resolve source identity.
`ServerConfig.config_pointer` adds a nullable JSON Pointer to the parsed entry,
escaping `~` and `/` in keys; legacy records default to null. Teaching views
show client/scope/name identity and explicitly label unavailable pointers.
Identifier-redacted reports scrub decoded pointer tokens (including project
home-path usernames and server aliases), then re-escape them as JSON Pointers.

`InjectionFinding.matched_span` is an additive nullable pair of start and
end-exclusive character offsets into the redacted, rendered `matched_text`.
Metadata evidence uses the shared full-field redact-before-slice helper,
trims context at word boundaries, and keeps complete match text within the
200-character bound. `matched_text` stays plain evidence without highlighting
delimiters. Terminal teaching views mark the matched span with `⟦…⟧`; HTML
escapes the text before using `<mark>`. Literal source delimiters are rendered
as codepoint labels to prevent forged match boundaries. Runtime excerpts remain
withheld and have null offsets, as do legacy records or oversized matches.
Unicode evidence includes its codepoint/position prefix and any `repr` escape
expansion in the length budget, trimming context while preserving the match.

Terminal and offline HTML explanations include the source path, config entry,
evidence, three possible-consequence steps, manual remediation, initial review
or containment time estimate, confidence limits, and `see: <reference URL>`.
An initial-review estimate is not a promised repair time. A suggested
`check --config` recheck remains static and does not verify runtime repairs.
SARIF rules use the reference URL as `helpUri`, include the same Markdown
reference in `help.markdown`, and append `see:` to each result message.
Results with matching config locations add `properties.config_sources`, a list
of source labels, identities, paths and entry pointers for those locations.
The checked-in reference is generated by `scripts/generate_findings.py`;
tests enforce exact equality with taxonomy and offline `explain` output.

Human-facing terminal text displays untrusted Rich markup literally and removes
ESC-led sequences and C0/C1 controls, except tabs and newlines. HTML text removes
the same controls before HTML escaping. Stdio server stderr is captured in a
bounded 4 KiB tail; debug logging emits the sanitized, redacted tail once after
the session ends. Text sanitation does not change JSON/SARIF field meanings or
schema versions; additive presentation metadata is described below.

For stable `2.x`, compatible minor and patch releases may add optional JSON
fields. Consumers should ignore unknown fields and should not fail when optional
fields are present. Existing stable fields should only be removed or renamed
with a release-note deprecation window and a breaking-version boundary.

## Safe review entry points

### Terminal summary and presentation grade

Terminal `check` output, including accepted legacy `scan` forms, starts with a
summary; `--details` retains the legacy tables and complete findings, and
`--verbose` adds per-tool permission details. The summary shows recorded coverage, all finding
and warning totals, at most three numbered manual action cards, and execution
disclosure. Cards include server/client attribution, recorded source paths,
plain-English titles, observations, consequences, manual steps, confidence limits
and recheck commands from the shared finding reference. Config findings use static
`check --config`; observed metadata uses bounded connected scans, and optional
detectors use the corresponding `scan` flags. Connected multi-check rechecks
require a manually prepared config containing only the listed reviewed entries;
the renderer does not start them or create that file. Unrecorded allowlists,
policy files, and canary safe-tool choices must be supplied again by the user.
An explicit-file summary labels its source "explicit file; parsed as Claude-style
config" and does not assert that its parser format identifies the client that
uses it. Paths are shown as recorded; JSON Pointers are not invented.
Coverage warnings take priority, then severity; the shell-wrapper action leads
within its severity. Related findings on one identity/source are grouped with
the highest severity, a manual launch/access action, and their remaining count.
No finding array, including an empty array, establishes that a check ran.
Existing library calls that omit the new `details` keyword retain the legacy
table presentation; CLI entry points select the summary explicitly.

`ux_summary` is additive serialized presentation metadata:

```json
{"grade": null, "caveat": "reach and hygiene, not a safety certificate"}
```

`grade` is `A`, `B`, `C`, `D`, `F`, or `null`. Config-only, empty, unknown,
unrecorded or incomplete requested coverage renders **Preview** and `null`.
The terminal uses the stored `review_summary` rubric described below, including
its grouped action counts and initial-review estimate. `ux_summary` is a
compatibility view: its grade always equals `review_summary.grade`, and its
caveat retains main's existing text. Recorded partial/not-run coverage or scan
warnings prevent a letter in both renderers. The current model records credential **key names**,
not literal config secrets: credential-heavy configs are review findings, not
proof of a secret in config. No new secret detector is added by this renderer.
The caveat is always on a nonempty summary. Existing `risk_score`,
`high_risk_servers`, all finding arrays and `schema_version: 1` retain their
meanings. Numeric capability exposure remains in details.

`--color auto` follows terminal detection; `always` forces ANSI and `never`
disables it. Presence of `NO_COLOR` disables ANSI even with `always`.
Shapes and words carry severity without color, including non-TTY output.
Goldens in `tests/fixtures/terminal/` cover 60, 80 and 120 columns using only
the synthetic sandbox fixture. Manual suggestions never edit files, invent a
package version, or promise an arbitrary shell expression has an equivalent
direct launch.

The strings below were reviewed against the approved UX grok section 4 tone
rules: plain consequence, an immediate manual step, calm limited all-clear,
and no jokes on D/F (the renderer uses no jokes on any grade).

| String | Purpose and tone |
| --- | --- |
| `Preview` | Static or insufficient coverage does not earn a letter. |
| `▲ Fix now` / `◆ Worth a look` / `● FYI` | Severity remains readable without color. |
| `✓ Looks fine in the checks completed; no findings need attention.` | All-clear limited to recorded completed checks. |
| `No findings were reported in the available evidence; checks remain limited.` | Empty findings do not imply completed checks. |
| `Your server configuration needs review before you connect.` | Shared config-health title; no incident claim. |
| `If a direct executable and argument list can express the intended launch` | Qualified manual shell-wrapper review; no equivalence promise. |
| `reach and hygiene, not a safety certificate` | Grade scope stays on the result. |


`check --json` (and bare `mcp-audit --json`) emits only the existing redacted
`AuditReport` JSON on stdout. Diagnostics and artifact notices use stderr in
this mode. `check --output-json FILE` writes the same document; `--sarif FILE`
and `--html FILE` use the existing generators. These entry points share the
same report model and `schema_version`, including additive `ux_summary`.
Legacy `scan --json PATH` no longer writes a file: the interceptor refuses it
with exit 2 before discovery and suggests `--output-json PATH` (see
[Legacy scan interceptor (3.0)](#legacy-scan-interceptor-30)).

`check` accepts the same optional detector flags, package verification/download
and LLM modes, canary tuning, timeout and concurrency limits as `scan`. These
options do not enable connections: the default remains static. Canary requires
an explicit `--config FILE`, no `--include-discovered`, and either a selected
`--connect --server` connection or `--connect-all`. Project scope still requires
the fleet's `--connect-project-configs` opt-in. `--pin-file` selects the baseline
for detectors as well as policy evaluation. `--verbose` enables per-tool terminal detail;
`--details` continues to show full findings and source coverage.

Permission overrides and saved ignore entries are applied through the shared
override pipeline before policy evaluation. Explicit-file checks load overrides
only when `--override-config` is supplied; discovery checks also load the default
override file. Policy egress and multi-tenant hosts merge with CLI lists, and
per-server policy egress allowlists augment the global allowlist.
`check --redact` scrubs identifiers from JSON stdout, JSON files, SARIF and HTML,
while keeping local terminal output readable. It takes precedence over HTML
`--show-host`. `--sarif-profile extended` includes configuration-health rules;
the default remains `compatibility`. Report fields and `schema_version` are unchanged.

Hidden compatibility flags preserve static safety: `--skip-connect` conflicts
with `--connect` and `--connect-all`, and `--config-only` requires `--config` and
conflicts with `--include-discovered`. Neither flag enables connections or additional discovery.

## Command aliases

`pin` remains a visible alias for `baseline pin`. The former top-level lab topic
commands (`agent-ui`, `authorization-posture`, `cache-contract`,
`enforcement-fixture`, `oauth-transcript`, `result-parcel`, `session-resume`,
and `task-time-machine`) are available only under `lab`. `safeforge-preinstall`,
`safeforge-run`, and `skillscan` are removed; use `safeforge preinstall`,
`safeforge run`, and `skills scan`. Removed spellings are unknown commands and
produce no compatibility notice. `--help-all` remains available and lists
registered command paths; ordinary help has no compatibility-alias section.

Bare invocation runs the static `check` path. `--config FILE` excludes discovery
unless `--include-discovered` is explicit. Saved overrides are not loaded for
explicit-file checks unless selected; remembered preferences are not loaded.
An explicit policy evaluates evidence without
enabling extra checks. Single-server connections require
`--connect --server CLIENT:SCOPE:NAME` (with `@PROFILE` for a Codex profile entry)
and exactly one matching entry with no collected config diagnostic for it or for a whole file. A rejected entry of another
server does not block it. A Codex server that is switched off or sets `cwd`, any Codex server while
`codex_config_not_read` is given, and any extension is refused before connecting. Fleet connections require `--connect-all`, which
conflicts with `--connect` and `--server`. The fleet uses the same source selection
as static review, retains skipped project audits and their warnings, connects
project servers only with `--connect-project-configs`, and connects Codex servers
only with `--connect-sources` (`source_not_connected` warns for each one left out).
Both opt-ins require either connection mode. `--max-concurrency` and per-session `--timeout` apply to the fleet;
queue wait is excluded from the timeout. Eligible large fleets use the same CLI
sharding path as legacy `scan`. No report fields or schema version change. Setup and
artifact-write errors exit 1; artifact path validation errors exit 2 before any
artifact is written. A failed policy exits 2 after requested artifacts
and JSON stdout have been written. Exit 0 does not certify security.

Both `check` and legacy `scan` reject artifact destinations that alias any
encountered configuration or policy input, or another artifact destination.
Both commands also protect their selected override input. Validation covers resolved
symlinks and hard links, including empty or malformed discovered configs;
the error names the output flag. `check` looks before the scan and again right
before it writes, `watch` before every report. A name that is not there yet also
counts as the same if only its case differs. While a config sits in a folder that
may not be opened, no report is written: that config could be a link to the
destination. Not covered: another program that swaps files between this look and the
write, or that moves a config to the destination while the scan runs. Existing distinct artifact files may still
be overwritten, except a settings file of an MCP client: `check`, `inspect`, `watch` and `skills scan` write
nothing to one in a known place, or to an existing file named like one (`watch` also refuses the name before the
file exists). So do the `lab` commands with `--force`, and `pin --pin-file`, which still takes an existing file
that holds only pins, and any `.yaml` or `.yml` file directly in a client's folder. Report fields and `schema_version` are unchanged.

Discovery reads only supported adapter candidates and the selected project
(cwd by default, `--project PATH` to select another). It skips symlinks, rejects
special files, and limits each file to 1 MiB, nesting to 64, containers to
20,000, and the review to 1,000 server entries. Explicit config selection may
resolve a symlink to a regular file. Skipped/malformed discovered files produce
config-health findings and partial coverage; an invalid explicit file is a
setup error. `inspect` lists identities and source statuses without connecting.
Absent discovered candidates are listed as `absent`, produce no config-health
finding, and do not reduce coverage. Existing unreadable or malformed files
remain diagnostic, including a selected Claude project entry that is not an
object. Config diagnostic summaries retain the redacted reason also in `details`.
`demo` uses the packaged copy of the synthetic `examples/sandbox` config only.

## Project config connection coverage

`audits[].server.scope` is an additive `workstation|project` field (default
`workstation` for older entries without project metadata). Cwd `.mcp.json`, cwd
`.vscode/mcp.json`, and Claude Code `projects.*.mcpServers` entries are tagged
`project`. Existing `project_path` values and `schema_version = 1` are unchanged.

Project entries retain config-inferred permissions and `connection_status:
"skipped"` unless `ScanOptions.connect_project_configs` is true. CLI `watch`
exposes this as `--connect-project-configs`; `--skip-connect` takes precedence
over the opt-in. `check` accepts the opt-in only with `--connect` or
`--connect-all`. Legacy `scan --connect-project-configs` is refused
by the interceptor. `pin`, pin refresh, and all `serve` tools use the
same project-skipping default. Workstation entries connect by default in the
library and CLI `watch` and `pin`. The [`serve` scan and lookup tools](#serve-tool-reach)
connect to workstation entries only with `connect=true`.
A project-only scan that skips all entries has `connection_mode: "skipped"`;
a mixed scan that attempts workstation connections has `"attempted"`.

Each project entry withheld by the scope guard emits a structured warning with
`code: "project_config_not_connected"`, `check: "connection"`, and its name in
`servers`. Its message includes the exact unspawned command/args, shell-quoted
with credential values redacted before quoting. Remote entries show their
redacted endpoint instead. Warnings also appear on the CLI console, but the
engine remains silent for library/MCP callers without a console. Explicit
`--skip-connect` never spawns, even with the project opt-in.
All SARIF profiles retain this warning as an invocation notification with
descriptor ID `MCP-PROJECT-CONFIG-NOT-CONNECTED`, its redacted message, and
the warning fields in `properties`. Coverage warnings, including
`project_config_not_connected`, are returned by every successful `serve` tool
response. `scan_mcp_servers`, `check_server`, and the `get_*_findings` tools
include them in their JSON `warnings` key; `check_server` retains its audit fields.
A `config_not_audited` warning names each config file or entry that was rejected, in
`check_server`, `list_discovered_servers`, `get_high_risk_servers` and the `get_*_findings`
tools (`scan_mcp_servers` lists these as `config_health_findings`). `check_server` fails only for a
name that a rejected entry or an unreadable file may hide, not for other servers.
`get_high_risk_servers` and `list_discovered_servers` retain their legacy JSON
lists in the first text block and in `structuredContent.result` (a JSON string).
Their MCP responses add `structuredContent.warnings`, containing the structured
scan warnings, and a second text block containing JSON `{"warnings": [...]}`.
These fields are present even for an empty result list or an empty warning list.
The published output schemas retain `result` and add `warnings`.
Warnings use the same report redaction as the existing warning-bearing tools;
no audit-report field or `schema_version` changes.

### `serve` tool reach

`scan_mcp_servers` and the lookup tools default to `connect=false` and review
configuration without connecting. With `connect=true`, they can start configured
stdio programs or contact configured endpoints for discovered workstation-scope
servers. Project-scope entries are never connected by `serve`. For
`scan_mcp_servers`, `skip_connect=true` always disables connections.

| Reach | Tools |
|---|---|
| Static by default. Connects to workstation-scope servers with `connect=true` | `scan_mcp_servers`, `get_high_risk_servers`, `check_server` (the named server only), `get_injection_findings`, `get_ssrf_findings`, `get_trifecta_findings`, `get_shadowing_findings`, `get_escalation_findings`, `get_provenance_findings` |
| Static, no network | `list_discovered_servers`, `get_integrity_findings` |
| Static toward MCP servers; contacts npm/PyPI registries only | `get_package_verify_findings`, `get_artifact_verify_findings` |

Seven tools return a `static_result` warning with `check: "connection"` when
`connect` is omitted or `false`: `get_high_risk_servers`, `check_server`, and the
injection, SSRF, trifecta, shadowing and escalation findings. Its message explains
the tool's coverage without a live listing. The other tools do not return it.
`get_provenance_findings` needs no live listing: it compares configuration with a
saved pin snapshot.

Tools that run pin-dependent checks (`check_server`, and the escalation,
provenance, integrity, package-verify and artifact-verify findings) return a
withheld pin baseline as a `pin_baseline_withheld` warning, which is partial
coverage, not a tool error. `serve` loads no policy and sets no exit code, so a
withheld baseline never fails a tool call.

## Missing tool annotations

`audits[].annotations_missing` is an additive boolean, false by default for
older reports. It is true when a listed tool omits `openWorldHint`, or omits
`destructiveHint` without declaring `readOnlyHint=true`. No listed tools means
false; config-only or failed listings do not imply annotation coverage.
`schema_version` remains 1. Existing annotation coverage fields are unchanged.

Missing hints no longer create permission findings or affect numerical scores
and policy gates. They produce one per-server terminal FYI and SARIF `MCP005`
`note` with `properties.kind: "annotations_missing"`, `target_type: "server"`,
and `severity: "low"`. Its stable fingerprint uses the existing algorithm with
namespace `MCP005/annotations_missing` and an empty tool target, so it cannot
collide with a genuine `MCP005` tool finding. The old default rows are consolidated.
Genuine capability rule IDs, tool-target fingerprints, and SARIF alert levels
retain compatibility, including the former annotation contribution when
selecting those levels. Retained tool/category findings also preserve the
former declared-confidence warning, even when independent keyword evidence
has lower confidence. Operator-removed findings are not restored. The note
is always `note`, independent of server risk.
It is informational metadata, not a reduced-coverage scan warning.

`audits[].permission_alert_score` is an additive nullable score (0–10) used
only to select genuine permission SARIF levels. The engine calculates it with
the legacy annotation contributions and the same operator overrides applied
to permission findings. It does not change `risk_score` or policy gates and
survives JSON round trips. Older reports default to null; SARIF retains its
annotation-based compatibility calculation when this score is unavailable.

`readOnlyHint=true` alone creates no `file_read` finding. Independent file
keyword evidence is retained, as are explicit positive network/destructive
declarations. A zero score is not a runtime safety claim.

## Annotation contradictions

`audits[].annotation_findings` is an additive list, empty by default (including
when reading older reports). Its entries contain `kind:
"annotation_contradiction"`, `tool_name`, `hint`, `declared_value`, `category`,
`confidence`, `severity`, `evidence`, `field_paths`, and computed `rule_id`,
`title`, and `remediation`. `schema_version` remains `1`; the existing
permission category and confidence vocabulary is unchanged.

MCP043 compares explicit served hints against existing keyword evidence at
MEDIUM or HIGH confidence. `readOnlyHint=true` contradicts `file_write` or
`destructive`; `destructiveHint=false` contradicts `destructive` only when
`readOnlyHint` is not true; `openWorldHint=false` contradicts `network` or
`exfiltration`. Each contradicted hint/category pair produces one finding.
Null hints, LOW keyword evidence, and absence of a keyword capability do not
produce contradictions. No behavioral, idempotence or intent inference is added.

MCP055 reuses the same `annotation_findings` entry with the additive field
`basis: "observed"` (older reports and MCP043 findings default to `"keywords"`).
It is produced only by `check --canary-check --canary-observe`, from tools the
canary actually called inside the observation sandbox: `readOnlyHint=true` with a
trap entry created, changed or removed (`category: file_write`), confirmed by the
immediately following call of the same tool. Network requests and permission
errors never produce MCP055.
Confidence is HIGH and severity `high`; `evidence` names the call and the effect,
never file contents, URL paths or queries.

Severity is HIGH for destructive evidence and MEDIUM otherwise. SARIF maps
these to `error` and `warning`, respectively, independently of the composite
score. Existing global `fail_on.severity` and permission `fail_on.permissions`
thresholds (including server overrides) gate the findings. Contradictions
appear in JSON and SARIF and add no separate numerical score; the restored
keyword permissions use existing scoring. Served hints retain their canary
eligibility veto. See [SCORING-MIGRATION.md](SCORING-MIGRATION.md).

## Report Redaction

### Shared HTML and terminal presentation grade

`AuditReport.ux_summary.grade` is an additive compatibility view of the stored
`AuditReport.review_summary.grade` presentation field:
`A`, `B`, `C`, `D`, `F`, or null. Existing `risk_score` fields retain their
meaning and values; `schema_version` remains 1. Grades never use numeric scores.
Config-only, empty, legacy/unknown-mode, and incomplete metadata reports have a
null grade and show **Preview**. Recorded partial/not-run checks and scan warnings
also prevent a letter. With completed metadata, F means hidden
instruction findings, a `secret_in_config` finding, or a shell-wrapper launch;
D means at least two distinct Fix-now findings on their raw identities or a read/fetch/send chain
with a shell capability; C means one Fix-now finding; B means Worth-a-look
findings only; A means FYI-only or no findings. The caveat "Reach and hygiene,
not a safety certificate" appears on the result itself. Optional checks and
their limits remain explicit in coverage; a letter does not certify runtime safety.

HTML orders the summary, Checked strip, Top fixes, Worth a look, FYI, collapsed
server summaries, and collapsed full audit log. Fix now / Worth a look / FYI
map to high / medium / low severity. Actions merge identical remediation on
one server identity and overlapping SSRF/egress advice for one target, retaining
source rules and remediation steps. Config-health finding families remain separate
even when their remediation matches; terminal cards can fold them for display.
Grading counts distinct findings before action grouping. Original finding rows remain in the log.
Explicit-file server cards show the source label and recorded config path, including
in the default HTML view. Passing an identifier-redacted report keeps those paths scrubbed.
`AuditReport.review_summary` is additive stored data, computed exactly once on
first presentation, redaction or serialization, after scan and policy evaluation.
It contains `actions` (each with opaque `identity` and `owner`, `severity`, display
`title`, `steps`, and `sources`, plus nullable `terminal` display data and
`card_group`), `action_counts` (high/medium/low), `action_count`,
`grade`, and `review_minutes`. All summary inputs participate: permissions,
capabilities, injection, SSRF/egress, annotations and missing labels, drift,
trifecta, escalation, provenance, integrity, package/artifact verification,
config health, fleet/shadowing, and policy. Identities are report-local ordinals
assigned using raw identities, never encodings or hashes of private identifiers.
Redaction rewrites only display text; decisions and identities stay fixed.
Renderers consume this snapshot, including after JSON reload or repeat redaction.
`terminal` stores the terminal card's title, consequence, step, source paths,
identities, rule, related count, recheck flags, connected-recheck disclosure,
observed evidence, confidence, repair estimate, manual step and reference link.
Its severity is supplied by the canonical action. Older saved actions default
to null and render from their stored title and steps without regrouping findings.
`card_group` is a nullable opaque `card-NNNN` ordinal, assigned before redaction.
It retains P2-2's visual folding of related actions into up to three cards;
folding never changes canonical actions, totals, grade or review estimate.
Only display text is redacted; action/owner/card ordinals and decisions survive.
The snapshot does not track later edits to findings; construct a new report for
a new review. Legacy reports without a snapshot compute one from their available
data; previously lost identities in legacy redacted reports cannot be recovered.
`ServerAudit.presentation_id` remains an additive nullable compatibility field;
new reports leave it null. Grouping no longer reads or populates it.
`scan --redact` and `--show-host` do not change the grade, action counts, or
review estimate. `schema_version` remains 1.
`PolicyViolation.audit_index` is an additive nullable nonnegative integer pointing
to its source row in `AuditReport.audits`; policy evaluation fills it for per-server
violations. It contains no raw identifier. Policy advice groups per affected
server identity, retains every distinct message, rule and server/tool target in
steps/sources, and takes the highest severity. Legacy name-only rows bind only
when the name identifies one audit; ambiguous/unbound rows remain separate actions.
Effort is a five-minute-per-action initial-review estimate, not measured repair time.
Empty tables say "No findings recorded" and refer to coverage, never "None."

HTML credential-redacts first, then hides whole-token hostname occurrences in
free text and home-path usernames, preserving symbolic enum/literal vocabulary,
server names and path
shape. `check --show-host` and `scan --show-host` opt into including the host
(and unsanitized path identifiers) in HTML only; credential redaction still applies.
`scan --redact` takes precedence: `--show-host` cannot recover scrubbed identifiers.
JSON/SARIF identifier defaults are unchanged. HTML remains offline with no JavaScript.

`node scripts/check_html_layout.cjs` checks the connected and config-only HTML
goldens at 1440/390 pixels in light/dark mode, collapsed and expanded. It asserts
no page-level horizontal overflow and AA muted-text contrast, then writes
captures to `output/playwright/`. It needs an already installed Playwright and
browser; `MCPAUDIT_PLAYWRIGHT_MODULE` can select an existing module and
`MCPAUDIT_BROWSER_CHANNEL=chrome` can select installed Chrome. It does not install
dependencies or contact configured servers.

Terminal, JSON, SARIF, HTML, and `serve` tool outputs use
`AuditReport.redacted()` to replace likely credentials with the literal
`<redacted>` token. This always applies, independently of `scan --redact`.
It covers secret-name assignments (including env-style names), secret
flag/value pairs in argv and text, bearer/basic credentials, and common
GitHub, OpenAI/Anthropic, Slack, AWS access-key, JWT, GitLab and npm token
shapes. Quoted JSON/dict assignments inside strings are covered, as are string
dictionary values under secret-named keys and string literals in a secret schema
property's `default`, `example`, `examples`, `const`, and `enum`, including
nested schema composition branches; non-string values and structure
are retained. Inline secret argv assignments redact the whole remainder of the
element unless an escape payload before the delimiter holds value text in some
reading, which withholds the element. An argv element is one shell word, so a
value runs to its end: an element is withheld whole when a reading of it (raw,
control-stripped, NFKC-normalized, an escape-sequence reading, or the terminal
reading in which ESC ESC restarts the sequence) gives a secret label and an
inline delimiter and either the readings differ from the raw element or
free-text redaction would leave a later word of the value visible, URL prefix or
not. Value words split at whitespace and at every character that ends a value
in the free-text or URL grammars (`,` `;` `&` `|` quotes and brackets); a later
word that starts a new `name=` assignment after such a separator belongs to
that assignment. Pairing is decided by the flag's own name, read in each per-character
NFKC reading from the first name after the leading dashes and punctuation up to
the first inline delimiter: recognizable secret flags such as `--＝password`
consume the following element, and an option whose inline value merely contains
a secret label (`--format=token`) never does. A secret flag consumes the following argv element even when that
element starts with `-`, consistently in reports and default pin snapshots.
That slot is ambiguous and is withheld as a credential; provenance cannot infer
a gained option there. Options outside secret-value slots remain distinguishable.
In any `scheme://` URL, userinfo, every query parameter value (including
non-secret parameters), and the entire fragment are redacted; query names,
hosts, ports and path shape remain visible. Userinfo extends through the last
`@` before a path, query or fragment boundary. Secret-named assignments within
each path segment are redacted. Enclosing secret assignments and flag/value
pairs redact their entire URL value before standalone URL spans are protected
from generic named-assignment matching, including secret-named hosts.
Nested `scheme://` URLs within paths are scrubbed independently. A secret-named
path assignment whose value is a URL redacts that whole value, including its path.
Malformed URL authorities are withheld in free-text copies as well as typed URL
fields, including warnings and default pin snapshots. Fields whose detection
transforms introduce, remove, or move credential delimiters are withheld rather
than risk restoring text removed by the raw pass. Unchanged context retains its
raw spelling, including Unicode and controls; human-facing renderers separately
sanitize terminal controls.

Provenance comparisons redact both sides. Changes confined to query values or
fragments therefore do not report drift, even for non-secret endpoint options;
this is an accepted limitation, like secret rotation. Query-name, host, port
and unredacted path changes remain distinguishable.

Secret-name matching recognizes token, API key, secret, password/passwd/pwd,
credential, signature, private/access key, session, authorization/authentication
and separator-delimited auth/sig components. `author`, `authority`, `oauth_callback_port`, plural
`tokens` (such as `--max-tokens`), `tokenizer` components, and separator-delimited
`session-name`/`session_name` labels remain visible; `session_id` stays secret.
Environment variable values are never read; env/header key-name
lists are retained.

Static metadata excerpts redact the complete source field before selecting
context. Match offsets follow credential replacements; a match inside a
redacted value includes the replacement token. Invisible codepoints in evidence
are rendered as `‹U+XXXX›`, including JSON `matched_text`; source metadata and
finding field paths retain their existing shape. The same helper protects
credential-target extracts, schema-property evidence, SSRF parameter/authority
evidence, and field text copied into escalation summaries and drift details.
Permission keyword evidence remains the rule vocabulary, not source excerpts.
Phrase evidence remains withheld when full-field credential matching detects
credentials, including after Unicode normalization. Runtime result and prompt
body excerpts remain withheld. All field excerpts are withheld if normalization
reveals a credential that raw redaction missed; serialized metadata strings use
the same withholding protection. Raw match indices are clamped to the field
bounds before redaction and extraction. No report field or schema version changes.

`scan --redact` additionally scrubs hostname, home-path usernames and matching
server-name text in shared file reports, with the existing stable server
aliases. Terminal output retains identifiers. Dictionary keys are not scrubbed.
Credentials are redacted before identifier aliases can replace secret flag names.
Report fields and `schema_version` are unchanged. Credential redaction is
best-effort pattern matching, not a guarantee that arbitrary or obfuscated
secrets are removed. Review reports before sharing them.

The config-only dictionary API always redacts credentials; its `redact=False`
option skips only identifier scrubbing. Pin tool snapshots redact credentials
while retaining hashes computed over the raw canonical tool metadata.
Escalation compares credential-redacted descriptions and schemas on both sides,
including legacy raw snapshots, so changes confined to redacted spans do not
produce escalation findings. Raw tool-schema hashes still detect metadata drift.
Pin launch snapshots apply the same argv and URL rules by default. See
[`PIN-MAINTENANCE.md`](../maintainers/PIN-MAINTENANCE.md) for the raw-argument escape hatch
and provenance comparison semantics.

## Synthetic performance measurements

The hostile-server test harness writes separate `timing.json` and `metrics.json`
artifacts; these are not `AuditReport` fields and do not change `schema_version`.
Alongside existing timing and process totals, additive coverage fields are:

- `analysis_invocations` and `analysis_tool_counts`: the number of permission
  analyzer calls and the tool count passed to each call, in invocation order.
- `process_roles`: the `server` or `child` role from each recorded PID ledger.
- `file_read_tools`: tool names with `file_read` findings, grouped by audit in
  report order.

Description gates require analyzer coverage and expected findings; the orphan
gate requires both server records and the child record. See the
[hostile-server threat model](HOSTILE-SERVER-THREAT-MODEL.md) for limits.

## Exit Codes

- `0`: the review completed and no applicable policy gate failed.
- `1`: command setup failed, such as invalid client or policy config.
- `2`, before anything runs: usage or artifact path validation failed, or the
  legacy `scan` interceptor refused a `would-silently-shrink` form. In these
  cases nothing is discovered, scanned or connected and no report is written;
  a refused `scan` prints its reason and a **not exact** replacement command
  (or none) on stderr.
- `2`, after reports are written: the review completed, requested report
  artifacts were written, and a policy gate failed. In `check` (and so in
  accepted `scan` forms) and `shadow`, any requested pin-dependent check with a
  withheld baseline fails this way even without `--policy`. JSON, SARIF, HTML
  and card outputs requested by `check` are written before this exit; `shadow`
  renders its terminal or JSON report before exiting. Output-write failures
  retain their existing error behavior.

Accepted legacy `scan` forms run `check` with the printed argv and exit with
`check`'s code.

`watch` does not exit for its implicit pin check's withheld baseline: the initial
scan and every rescan write reports with incomplete coverage and render the
`pin_baseline_withheld` warning. At the start, `watch` exits 1 with one line if the
`--config` or override file cannot be used or a report cannot be written, and 2 if a
report destination is refused. Later it prints the line, leaves that report out
and keeps watching. Library callers of `run_scan`, library policy
evaluation, and `serve` do not acquire this one-shot CLI gate.

Subcommands with standalone experimental contracts document their own exit
codes below; they do not change the stable review exit contract.

## Session Resume Fault Lab v1 (experimental)

`mcp-audit lab session-resume` is separate from `AuditReport`. Its strict contract
identifiers are:

- `mcpaudit.session-resume.scenario.v1`;
- `mcpaudit.session-resume.transcript.v1`;
- `mcpaudit.session-resume.report.v1`; and
- `mcpaudit.session-resume.suite-report.v1`.

Authoritative schemas are emitted by `session-resume schema scenario`,
`transcript`, `report`, and `suite-report`. Canonical JSON is UTF-8, compact,
key-sorted, and terminated by one newline. It contains the scenario SHA-256,
protocol profile, exact logical-time transcript, assumption provenance,
actionable `MCPSR000`–`MCPSR009` findings, independent delivery-safety states,
and the fixed claim ceiling
`local_model_observations_only_exactly_once_unproven`.
Supplied session identifiers are bearer-like input and are serialized only as
deterministic report-local pseudonyms (`session-ref-001`, ...). Result delivery
counts are correlated per request across distinct event IDs, so one request's
duplicates cannot mask another request's missing result. At-least-once support
requires completion evidence for every accepted request, and a dropped result
remains provisional when a later valid replay delivers that same event. Supplied
files are revalidated by device, inode, size, and nanosecond modification time
after the bounded descriptor read.

`session-resume run` exits `0` for a valid replay, including an intentionally
faulty scenario, and `2` for selection or input-contract failure. It has no
network or output-file mutation path; readable or JSON reports go to stdout.
The standalone contract does not add fields to the stable scan JSON schema.

## JSON Report

The JSON report is the serialized `AuditReport` model. Consumers should treat
unknown fields as additive. Important stable top-level fields:

- `schema_version` — integer version of this report contract (currently `1`).
  Bumped only on breaking shape changes (field removals, renames, retypes);
  additive optional fields do NOT bump it. Consumers wanting runtime drift
  detection should check this field before relying on field access.
- `scan_timestamp`
- `connection_mode` — `attempted` when server connections were attempted,
  `skipped` for a `--skip-connect` config-only scan, or `unknown` when an older
  report omitted the additive field. This prevents zero connected and zero
  failed servers from being mistaken for a clean connected scan.
- `servers_discovered`
- `servers_connected`
- `servers_failed`
- `total_tools`
- `high_risk_servers`
- `audits`
- `config_health_findings`
- `coverage` — additive map of check names to `{state, reason}`; see below.
- `policy_result`

Tool entries retain all existing fields and add nullable `title`, `output_schema`,
`icons` (a list of JSON icon objects), and `meta` (the served `_meta` object).
`schema_version` remains 1. Pin hashes use `mcpaudit.tool-surface.v2`: default-filled
annotations, omitted null/empty optional fields, served schemas, sorted compact
UTF-8 JSON with a trailing newline and rejected NaN/Infinity. Canary tool
comparisons use the same normalized tool form and serializer. Legacy v1 pins are
never compared (3.0 does not hash v1) and scans never upgrade or rewrite them;
`pin --refresh` reviews the full current surface as a new pin. See
[Pin Maintenance](../maintainers/PIN-MAINTENANCE.md) for migration.

Saved-pin consumers add `pin_verification: {state, kid}` per server when a
baseline exists. States are `verified`, `unsigned`, `untrusted_signer`,
`bad_signature`, `tampered_entry`, `retired_key`, and `schema_outdated`;
`kid` is nullable and accepts only the 16-character lowercase hex key ID.
`pin_integrity_findings` contains HIGH `MCP027` findings for untrusted signers,
invalid signatures, and modified entries. Each finding includes `state`,
`server_name`, nullable `kid`, `summary`, `severity`, `rule_id`, `title`,
`description`, and `remediation`, plus the standard finding reference fields.
Failed verification skips all saved-baseline comparisons, including the canary's
first-listing comparison (a trusted mixed entry still compares its v2 rows there,
excluding its legacy v1 tool names); independent in-session canary comparisons still run.
The findings reach JSON, terminal/HTML summaries, SARIF, and the opt-in
`fail_on.pin_integrity: true` policy gate. A server with an MCP027 finding never
satisfies `require.pins`, and enabled baseline-comparison gates (`fail_on.drift`,
`escalation`, `provenance`, `integrity`, `package_verify`, `artifact_verify`) add a
HIGH violation stating that their comparison was withheld. When the scan did not
verify a server (no pin-based check ran), `fail_on.pin_integrity` verifies the
selected pin store directly. Policies without signed pins, and report
`schema_version`, are unchanged. Genuine legacy v1 pins warn (`pin_schema_outdated`)
and do not produce `MCP027` unless signing expectations or a signed manifest with
missing trust establish a failure; they are never a comparison baseline, whether
or not a key is trusted, so their baseline is withheld (`pin_baseline_withheld`,
no drift/escalation/canary/provenance comparison, `require.pins` unmet, enabled
comparison gates fail). An entry whose tool rows are all v1 under an
entry-level `pin_schema: 2` or `protocol` marker is withheld the same way and
counts zero tools for `require.pins`, as is an unmarked entry with no tool rows
(the shape MCPAudit 2.0-2.8 wrote for a zero-tool server; 2.9+ marks empty
entries, which remain usable empty v2 baselines). In a mixed entry the v2 rows compare, only
the v2 rows count for `require.pins`, and the v1 rows are excluded from `NEW`,
`CHANGED` and `REMOVED` drift; `pin_schema_outdated` lists the excluded tool
names as uncovered. Policy violations for a withheld v1 baseline state that it
"is a schema v1 pin, which is never compared". A v1 entry for a
server with a recorded signing expectation or rollback high-water mark is a
downgrade and is `tampered_entry`. Unsigned v2 pins warn (`pin_unsigned`) and remain usable only
while the separate trust store holds no usable trusted key (active, or retired
within grace): once any key is trusted, including a public-key-only CI store
populated by `pin trust-key --add`, an unsigned v2 entry is `tampered_entry` and
HIGH `MCP027`, and pin writes refuse to produce unsigned v2 entries.
Successful signed writes and verification record a per-server `signature_required`
expectation there; existing verified timestamp history also implies it. Missing
required signatures, remaining signing metadata without a signature, or unreadable
signing expectations produce `tampered_entry` and HIGH `MCP027`, including when
tool entries claim v1 and when the whole entry or pin file is missing, renamed,
empty, or unparseable. The expectation is written only after the signed pin file
write succeeds. `pin --clear SERVER` is the explicit recovery path: it removes the
entry and that server's expectation and rollback history. Each successful signed
write also advances the per-server rollback high-water `pinned_at`, so restoring an
older validly signed entry warns `pin_rolled_back` (verification stays `verified`)
even when no scan verified the newer pin. Rollback is decided from a read before
any trust-store write, so a failed update still warns `pin_rolled_back` alongside
`pin_rollback_tracking_unavailable`; a fresh CI trust store has no high-water
mark until its first verification. Retired-key grace is bounded to 0-3650 days;
an invalid or unrepresentable persisted retirement deadline makes that signer
`untrusted_signer` (HIGH `MCP027`) instead of failing the scan.
While any key is trusted, the pin file must also carry a signed document-level
`manifest` (`schema: mcpaudit.pin-manifest.v1`, plus the same `signature`,
`signer`, `surface_sha256` and `canonical_bytes_len` envelope). It maps every
signed server name to its entry's `surface_sha256` and is re-signed on every
signed write, re-sign, rotation and `pin --clear`. Verification then fails closed
with `tampered_entry` (HIGH `MCP027`) when the manifest is missing, invalid or
signed by an untrusted key (every scanned server except genuine legacy v1
entries), when a listed server's entry is missing, renamed or does not match its
digest, or when a signed entry is not listed (spliced in). This covers
public-key-only CI with no per-server expectation. Writers refuse an invalid
manifest or one listing missing entries (restore them or `pin --clear` each);
a file with no manifest yet gets one on its first signed write, so after
`pin keygen` run `pin rotate-key --resign` (or re-pin) to sign one. Clearing a
signed server needs the signing key while keys are trusted. An unsigned workflow
without trusted keys does not require a manifest. A manifest carrying a signature
still requires independent trust: a missing trust store makes it invalid and
produces HIGH `MCP027` (`untrusted_signer` for untrusted signed entries,
otherwise `tampered_entry`) for scanned servers, including missing
entries and legacy substitutes, with all saved-baseline comparisons withheld.

Newly signed manifests also contain a signed positive-integer `sequence`, starting
at 1 and incrementing on every signed pin-file write, including re-sign, rotation
and signed clear. Writers read the previous value under the pin-file lock. An
older manifest without `sequence` remains valid without a minimum requirement;
its next signed write starts at 1. Altering or stripping a signed sequence fails
manifest verification. This is a per-file write counter, not external history:
restoring an older file before signing can reuse a previously issued sequence.
`require.pin_min_sequence: N` and `scan`/`check --pin-min-sequence N` require an
independently trusted, verified manifest with sequence >= the positive integer N.
Missing, invalid, unsigned, untrusted and sequence-less manifests fail this gate,
even with no scanned servers. When both minima are set, the higher one applies.
Failure adds a HIGH `policy_result.violations` entry with rule
`require.pin_min_sequence` and returns policy exit 2; no new per-server verification
state or report field is introduced, and `schema_version` is unchanged. Keep the
minimum protected separately from the pin file to resist rollback of both.
Verification uses the separate trusted public-key store,
never an embedded public key or a private signing key.

`scan --pin-file PATH` selects the saved baseline. `pin --status --json` adds
`schema`, `signed`, `kid`, and `public_key` per server. These status fields
describe the saved entry, and are not themselves verification evidence.
The additive `trusted_public_key` is nullable: it comes from the separate trust
store only for a verified signature (including a retired key within grace).
Terminal status prints only this authenticated key for CI; the existing JSON
`public_key` remains untrusted embedded metadata. Status also adds `verification`
(the nullable verification state) and `baseline_usable` (false when scans withhold
the baseline); terminal status shows them in a Verification column, marked
"(withheld)". Status JSON also includes a `warnings` array, using the scan
warning shape (`code`, `message`, `check`, `servers`); v1 entries include the
`pin_schema_outdated` migration warning here and in terminal status. Ordinary
pin writes, refresh, rotation and re-signing refuse failed
baseline verification, except for the explicit unsigned v2 refresh migration
described below.

Escalation findings add `kind: annotation_delta` and an `annotation_changes`
list of hint names (empty for other kinds). This is HIGH `MCP018` for
readOnlyHint true→false, destructiveHint false/absent→explicitly true, or
openWorldHint false→true. Hint removal uses MCP defaults. Uncovered legacy
annotations do not establish deltas. These hint names also appear in terminal,
HTML, SARIF result properties and `get_escalation_findings` output.
`pin --refresh --json` adds `uncovered_fields` rows with `tool_name`, `field`
and `summary: "not compared; schema v1 row reviewed as new"` for every field
(description, inputSchema, annotations, title, outputSchema, icons, meta) of a
served tool whose saved row is v1. Each `drift` row carries two additive
fields. `current_surface` is, for a `new` row, the credential-redacted snapshot
a pin write would store (`description`, `input_schema`, `annotations`, `title`,
`output_schema`, `icons`, `meta`, all nullable), and `null` for other statuses.
It is not the whole of what `--apply` trusts: the pin hash covers the raw served
surface, so text withheld by credential redaction (which can include injected
instructions after a `token=` or under an `api_key`) is trusted by the hash but
absent from the snapshot. `current_surface_redacted` therefore lists, for a
`new` row, the sorted field names whose served value differs from the redacted
snapshot (`[]` when nothing was withheld); it is `null` for other statuses. The
withheld text is never emitted. Terminal review prints the same redacted
snapshot, terminal-safe, one line per field, each value bounded to 400
characters (the truncation marker points to `pin --refresh SERVER --json` for
the full value), and under each affected field a line stating how many values
credential redaction withheld and that the pin hash covers the served text, so
the server is inspected before `--apply`. It also adds `baseline_verified` and
nullable `baseline_note`. A v1 baseline (all tool rows v1, with or without an
entry-level v2 marker) is not compared in refresh review: every current tool is
reported as `new`, as for a first pin, with `baseline_verified: false` and a
note; terminal review labels it and never reports "No drift found". In a mixed
entry the v2 rows compare and every served tool with a v1 row is reported as
`new` with its full current surface, with `baseline_verified: false` and a
mixed-entry note. `--apply` writes v2 rows for the observed tools and drops
retained v1 rows, including rows for tools no longer served.
Unsigned v2 migration review uses the same fields (`baseline_verified: false`
and an unsigned migration `baseline_note`) while scans continue to withhold the
entry with `MCP027` under trusted keys. Only entries without signing metadata,
a per-server signing expectation, or a signed manifest binding are eligible.
`--apply` requires a trusted private key and signs a fresh live baseline; it
does not retain removed tools or saved registry hashes. Signed-integrity failures
remain blocked. No JSON fields or schema version change.

Each audit may include:

- `tools`, `prompts`, and `resources`
- `permissions`
- `capability_findings`
- `injection_findings`
- `ssrf_findings`
- `trifecta_findings`
- `drift_findings`
- `risk_score`
- `non_tool_risk`
- `llm_analysis` — present when `--llm-analysis` was requested. This versioned
  object records `status` (`complete` or `unknown`), a stable `reason_code`,
  `source_trust`, analyzer/model provenance, candidate/analyzed tool counts,
  and the number of admitted findings. `unknown` never means clean.

### Opt-in negative conformance lab

`lab --conformance-probe --url URL` emits a separate JSON artifact with
`contract: mcpaudit.conformance-probe.v1`, `protocol_version: 2026-07-28`,
nullable numeric `control_status`, boolean `modern_control`, `observations`,
and a fixed `claim_ceiling`. This is not an `AuditReport`; existing fields and
`schema_version` are unchanged.

Each observation contains `probe` (`T7` or `T9`), `variant`
(`protocol_version`, `method`, `name`, or `origin`), `verdict`
(`pass`, `fail`, `unknown`, or `not_run`), a fixed `reason`, nullable numeric
`status`, and nullable integer `error_code`. Reasons are `expected_rejection`,
`negative_request_accepted`, `request_unavailable`, `unexpected_response`,
`modern_control_unavailable`, `origin_control_unavailable`, or `loopback_only`.
T7 requires a successful modern discovery control and HTTP 400 / `-32020`
rejection. T9 is loopback-only and requires HTTP 403 after a control that was
not itself rejected with 403. No endpoint, response text, response headers,
credentials, cookies, or session identifiers appear in this artifact.
See [the lab guide](labs/README.md#negative-conformance-probes-explicit-opt-in)
for request bounds and verdict limits.

### Connected protocol observations (additive)

`audits[].protocol` is present when an SDK session was negotiated and inspected.
Static/config-only scans and reports without session evidence omit it; the model
defaults to null on load. It records:

- `negotiated_version`, and `era`: `modern`, `legacy`, or `unknown`, classified
  using the SDK's explicit version sets, never a guessed date cutoff.
- `discover_supported`: true when the SDK retained a discover result, false
  after an explicit method-not-found response, null otherwise. A fallback
  handshake alone cannot establish unsupported discovery.
- `server_info`: nullable, redacted `{name, version}` advertised by the peer.
  It is a display identity, not an authenticated identity.
- `session_id_minted`: true when an observed HTTP response carried
  `Mcp-Session-Id`, false when HTTP responses were observed without it, null
  when unobserved (including stdio and legacy SSE). No header value is retained.
- `extensions`: advertised extension identifiers only; no extension settings.
- `logging_advertised`: nullable capability observation.
- `cache_hints`: per-response metadata for discover and listed tools, prompts,
  and resources. Each record has `method`, `listing` (session-local index),
  `page`, nullable `ttl_ms` / `cache_scope`, and `ttl_ms_present` /
  `cache_scope_present`. Presence flags distinguish absence from invalid values;
  non-integer TTLs and invalid scopes are withheld as null. Negative integer
  TTLs are retained before SDK normalization. Failed metadata validation can
  retain hint evidence without admitting the tool/prompt/resource surface.
- `tools_order`: ordered name lists from complete tool listings only. Repeated
  listings come from an already requested canary; this check makes no extra calls.

Nonempty `audits[].protocol_findings` contains low-severity advisories with
`rule_id`, `title`, `summary`, `remediation`, `target_type`, `target_name`,
`requirement_level`, and `reference_url`. Empty lists are omitted to preserve
legacy output. These findings appear in terminal, HTML, SARIF (note level),
and suppression/review summaries without altering numeric permission scores.

| Rule | Evidence required | Requirement level |
| --- | --- | --- |
| MCP044 | Observed legacy negotiation on HTTP | advisory |
| MCP045 | HTTP response carried a session-ID header | advisory |
| MCP046 | Known-modern peer advertised logging (SEP-2577) | advisory |
| MCP047 | Known-modern complete response omitted a required cache hint (SEP-2549) | protocol_must |
| MCP048 | Explicit scopes differ across pages of one complete modern listing (SEP-2549) | protocol_must |
| MCP049 | Observed invalid TTL, including one the SDK clamps rather than rejects | protocol_must on modern peers; advisory otherwise |
| MCP050 | Two complete tool listings have the same name multiset but different order | protocol_should |

Rules deduplicate by rule and method/target per session. Missing/unavailable
session evidence, failed RPCs, or incomplete pagination alone do not establish
missing hints, cross-page scope drift, tool removal, or ordering changes.
SDK-rejected cache metadata retains partial listing coverage and a fixed rule
message, never the validation input. A clamped TTL can produce MCP049 while
the tool listing still completes. Advertised extensions alone emit no finding.

`drift_findings[].requirement_level` defaults to `heuristic` for old reports
and saved-pin comparisons (the default is omitted on export). Modern observed
tool-surface session drift adds `protocol_must` and cites SEP-2567 in its summary;
prompt/resource drift stays heuristic. This label does not change severity.
The report `schema_version` and all existing fields retain their meanings.

### Agent-visible text and prompt arguments (additive)

`prompts[].arguments` remains the ordered list of argument names. The optional
`argument_details` list adds `{name, description, required}` for each argument,
in server order. Description and required are nullable, preserving an omitted
SDK flag rather than inventing one. Older reports load with empty details;
static injection checks then fall back to the legacy names.

Static tool injection checks inspect name, description, `annotations.title`,
and every input-schema string leaf, including nested metadata, definitions,
defaults, enums, and examples. No references are fetched or decoded. Existing
top-level property-name keyword checks are retained. Permission inference also
inspects reachable nested property names through the bounded SSRF schema walker,
including objects, array items, composition branches, and same-document `$ref`
targets. Unreferenced definitions do not contribute property-name matches;
their string leaves remain part of the separate agent-visible text scan.
Tool name and description permission weights remain 3 and 2; property names
and the added text have weight 1. HIGH confidence still requires a score of 6.
Annotation suppression behavior is unchanged.

`injection_findings[].field_path` is an optional JSON Pointer into the report
object for a tool, prompt or resource (for example `/annotations/title`,
`/input_schema/properties/options/description`, or
`/argument_details/0/description`). It is null for older findings, legacy
resource phrase findings, and runtime result/body findings. `permissions[].field_paths`
lists all matching tool field pointers for an aggregated keyword finding;
annotation findings and legacy reports default to an empty list. Existing
evidence strings are retained.

Text matching for static injection, runtime result/body rules and shadowing
uses shared NFKC, removal of `Cf` format characters, Unicode tag-block characters
(U+E0000–U+E007F) and variation selectors (U+FE00–U+FE0F, U+E0100–U+E01EF),
then a curated confusable fold. This does not decode tag payloads.

`OBFUSCATED_METADATA` is a MEDIUM structural injection finding (SARIF `MCP008`).
Its description names the codepoint classes and source field pointer.
Invisible classes trigger independently of phrase matches; curated Greek or
Cyrillic confusables trigger when mixed into a Latin-shaped word. Pure non-Latin
names, ordinary accented Latin text, and NFKC compatibility changes alone do
not trigger this anomaly. Runtime findings describe `/body` and retain the
existing withheld-excerpt marker and null `field_path`.

Source capability fields retain their original Unicode codepoints rather than
the matching form. Static `matched_text` evidence uses full-field credential
redaction before slicing and displays invisibles as `‹U+E0020›`-style markers
in JSON as well as terminal, HTML, and SARIF. Other source values in JSON and
SARIF structured properties retain their existing representation. No existing
field is removed or renamed and `schema_version` is unchanged.

Property-name evidence points to that property's schema object. Pointer tokens
escape `~` as `~0` and `/` as `~1`.
Nested property-name matches also add `schema property '<pointer>'` to existing
keyword evidence. Repeated references to the same schema property are counted
once. The shared property walker visits at most 2,048 schema nodes, descends at
most 64 levels, and admits at most 4,096 properties; external references are
never fetched. Existing fields and `schema_version` are unchanged.

Incomplete property traversal produces `warnings[]` with
`code: permission_schema_incomplete` and `check: permission_analysis`.
Messages contain only fixed reason codes: `node_budget_exceeded`,
`depth_budget_exceeded`, `property_budget_exceeded`, `unresolved_reference`,
`unsupported_dynamic_reference`, or the fallback `schema_traversal_incomplete`.
Reference text is not copied into these warnings. Findings from the inspected
portion are retained. Escalation comparison collects the same status from both
current and pinned tool schemas and emits the warning with
`check: escalation_check` when either traversal is incomplete.

The separate agent-visible text extractor admits at most 256 text fields per
tool, 16,384 characters per field, and 65,536 characters in total. Its schema
traversal visits at most 2,048 nodes, descends at
most 64 container levels, and limits each field pointer to 2,048 characters.
Cycles, over-budget branches, and oversized paths are skipped; long fields are
truncated. Prompt static injection text uses the same field and character caps.
Exhausted budgets produce `warnings[]` with `code: agent_text_incomplete` and
`check: agent_visible_text`; findings within the inspected prefix are retained.
Clean findings under this warning do not establish complete text coverage.
The canary rejects tools with incomplete text inspection, even when explicitly
marked safe. Required-argument prompt skip warnings name the prompt and required
arguments without providing or guessing argument values.

These additions keep `schema_version` unchanged.

### Runtime canary fields (additive)

`check --canary-check` uses the existing `AuditReport` contract and the
[review exit codes](#exit-codes); legacy `scan --canary-check` is refused by
the interceptor. Each exercised audit includes `canary` with `requested_calls`,
`completed_calls` (successful protocol `tools/call` responses),
`prompt_get_calls` (attempted `prompts/get`, including errors),
`baseline_hash` / `current_hash` (captured surface SHA256),
`status` (`complete`, `partial`, or `no_safe_tools`), and
`warnings`. `complete` means the bounded protocol exercise completed; it does
not establish server safety. Degraded coverage also adds a top-level warning
with `code: canary_incomplete` and `check: canary_check`. Inspect this alongside
connection status; findings already observed are retained on session failure
or timeout.

Additive, optional fields for compatibility with older reports:

- `observed` and `observed_calls` (`--canary-observe`): `observed` is true when
  the stdio session ran under macOS `sandbox-exec` in a per-server trap. Direct
  file writes by the server's process tree are allowed only in the trap's
  TMPDIR, XDG_CACHE_HOME and XDG_STATE_HOME folders and to `/dev/null`; other
  device writes (terminals, serial devices) are denied. Outbound network is
  allowed only to the trap's own logging proxy on loopback: HTTP(S)_PROXY point
  at it, and it records the requested host and refuses the request. NO_PROXY
  exempts loopback names (including `*.localhost`, `localhost.`, unspecified and
  IPv4-mapped loopback addresses) from the proxy, and direct connections to every
  other loopback port are denied, so a local HTTP proxy, Docker's TCP API or a
  database on loopback cannot carry traffic or effects out unobserved.
  Unix-socket connections and name resolution for non-local hosts are denied
  too. Servers that need Docker, a database, a loopback helper of their own or
  DNS may fail to start under observation, or their calls error; an errored call
  without an effect is inconclusive, never MCP055. The real HOME and working folder stay readable. The sandbox
  is not total containment: Mach and XPC IPC to other processes stay open.
  If the sandbox cannot start, or the platform has no `sandbox-exec`, a stdio
  server is not started (`connection_status: failed`) rather than exercised
  without it.

  Each `observed_calls[]` entry records `tool_name`, `call`, `files_changed`
  (trap-relative files, folders and links, first 10) and `files_changed_count`
  (created, modified or removed; logs and caches count), `blocked_operations` (a
  permission error on the server's stderr), `network_hosts` (validated
  `host[:port]` only, at most 50 distinct per call; a request whose host cannot
  be validated appears as `(unparsed request)`), `network_unknown` (requests
  whose destination could not be validated, or past the proxy's 10,000-entry
  log or 32-connection cap), `errored`,
  `contradicted_hints`, `verdict` (`contradiction`, `consistent`, or
  `inconclusive`) and `inconclusive_reason`.

  Only `readOnlyHint` can be contradicted. A write is attributed to a tool only
  when the server was quiet just before and just after the call and the
  immediately following call of the same tool shows the same hint contradicted.
  That confirming repeat counts against `--canary-calls`; when an effect first
  appears on the last budgeted call, one extra call is made so it can be
  confirmed, so `completed_calls` can exceed `requested_calls` by one.
  These are `inconclusive`, never MCP055: a one-off effect; writes seen during
  calls to different tools (the server's own logging or caching); writes by every
  judged tool exercised (read-only or marked safe), when there are two or more,
  judged from raw effects whether or not each was repeated (per-request
  activity); with only one judged tool exercised, repeated changes to the same
  entries. A tool counts as judged when at least one of its calls changed trap
  entries, or the trap was fully scanned and the call neither errored nor
  reported a permission error: an errored or blocked call without an effect
  may have stopped before the server's own per-request write, so it is not
  evidence that the server writes only for some tools. Also inconclusive: a permission error, even
  when the same call also changed files; activity just before or after the call; a trap that cannot be fully
  scanned (over 5,000 entries, over two seconds, or unreadable; the trap is
  walked through no-follow folder handles so a link cannot lead the scan
  outside it, and entries are compared by size, modification and change time, and
  mode, so an equal-length overwrite or a permission change still shows); and an
  errored call without an effect.

  Network requests are evidence, not contradictions: `openWorldHint` describes a
  tool's domain, and a closed-world tool may call its own fixed remote backend.
  When tools declaring `openWorldHint=false` make proxied requests, a canary
  warning starting `For review:` lists the hosts, and counts requests to an
  unknown destination (unparseable or past the caps); it does not change
  `status`. Network
  evidence covers only clients that honor HTTP(S)_PROXY: a direct connection is
  denied by the sandbox but may not appear at all.

  The trap is removed when the session ends. Folders a server made inaccessible
  (for example `chmod 000`) get owner access back first, through no-follow
  folder handles and without following links. If anything still remains, a
  canary warning names the temporary folder to remove by hand; it does not change
  `status`.

  Inconclusive or unobserved calls, a sandbox that fails to start, and a server
  that fails to start under the sandbox add canary warnings and make `status`
  `partial`. If later analysis exhausts the per-server budget, the audit is
  reported as `timeout` without partial static analysis, but completed
  `canary` observations and confirmed MCP055 findings are kept. Non-stdio
  transports leave `observed` false and add a warning; on a
  platform without `/usr/bin/sandbox-exec`, `check` and `run_scan` refuse
  `--canary-observe`. Each observed call adds about one second of quiet
  checks, which counts against `--timeout`; `check` warns when `--timeout` looks
  too short for the requested calls. One empty-argument call and its
  repeat cannot prove a hint true for other inputs, and with a single judged tool
  exercised, a server that writes a new file on every request can still be
  reported against that tool.

- `client_identity`: the presented MCP client name/version, e.g. `mcp-audit/4.2.2`;
  MCPAudit presents this explicit identity on stdio, Streamable HTTP, and SSE,
  in canary and ordinary connected scans. Older reports load with an empty string
  (identity unrecorded), not the current package identity.
- `client_identities`: names/versions whose sessions reached the initial listing,
  in probe order; defaults to an empty list for older reports. The original
  `client_identity` continues to describe the primary session. Stdio canaries
  use two identities by default; HTTP/SSE use one unless `--canary-identities 2`
  is requested. `--canary-identities 1` disables the differential probe. The
  supported count is 1–2. The alternate client advertises roots support whose
  callback returns no roots, without granting filesystem access or sampling.
- `baseline_source`: `pin` when a complete v2 saved tool snapshot is used,
  otherwise `session` (also the default for older reports). V1 pins are not
  promoted. Saved tool snapshots are compared against the initial listing at
  `after_call: 0`, so pre-session changes are HIGH findings even without
  `--pin-check`. Prompt/resource baselines remain the initial session capture.
  Saved credential-redacted snapshots are compared with redacted tool metadata
  at call zero only; subsequent session and identity comparisons retain raw
  surface hashes. A pin-based `baseline_hash` incorporates reconstructed,
  credential-redacted snapshots; `current_hash` retains the live capture hash.
  Pins are never written by the canary. V2 snapshots must contain every persisted
  tool field, including explicit nulls for absent optional metadata. Malformed
  or incomplete snapshots invalidate the saved baseline for that server. Corrupt
  pins produce `pin_baseline_corrupted` and an explicit fallback to the in-session baseline.
- `elapsed_seconds`: wall duration measured with a monotonic clock, from connection
  through session teardown, including failure or timeout; null when unrecorded.
- `call_budget`: K, equal to the unchanged `requested_calls`; older reports infer
  it from `requested_calls`.
- `not_excluded`: limitations, always populated for new sessions, even when
  `status` is `complete` and `warnings` is empty. Stable identifiers in order:

| Identifier | Behavior not ruled out |
| --- | --- |
| `time` | Activation after elapsed time |
| `randomness` | Randomly activated behavior |
| `call_count_gt_budget` | Activation after more than K tool calls |
| `client_identity` | Different behavior for another client identity |
| `arguments` | Different behavior for other arguments |
| `other_tool_sequences` | Activation by other tool call sequences |
| `later_sessions` | Different behavior in later sessions |

Terminal and HTML show status, completed tool calls / budget, and the human
limitations beside the server verdict. SARIF adds exercised-server summaries
to `runs[0].invocations[0].properties.mcpAuditCanary`, including `server`,
`status`, `completed_calls`, `call_budget`, `client_identity`, `elapsed_seconds`,
`not_excluded`, and the corresponding `not_excluded_descriptions`. New sessions
also include `client_identities` and `baseline_source`. Existing rule IDs remain
unchanged; differential results add the optional `kind` property described below.
Non-canary rendering is unchanged. The SARIF invocation's required
`executionSuccessful: true` denotes completed scan/report
execution, not a clean security verdict.

`drift_findings` includes both saved-pin and session comparisons. Additive
fields are `source` (`pin` by default, `session` for the canary), `severity`
(`medium` by default, `high` for session changes), `after_call` (1-based, null
for saved pins; 0 for initial comparisons), `surface_type` (`tool`, `prompt`, or
`resource`), `surface`
(`tools`, `prompts`, `prompt_results`, or `resources` for sessions), and
`field_changes`. Each change has a JSON Pointer `path` within the capability
and canonical SHA256 `before_hash` / `after_hash`; null means an absent field.
Raw changed values are withheld. `target_type` follows `surface_type`;
the retained legacy `tool_name` / `target_name` also identifies prompts and
resource URIs. The optional `kind` is `IDENTITY_CONDITIONED_SURFACE` for a
difference between the two identities' initial tool/prompt/resource listings
or empty-argument prompt response descriptions and roles, and null for other
drift (including older reports). These findings remain
`source: session`, `severity: high`, and `after_call: 0`; they use SARIF MCP009
with `properties.kind` and a distinct fingerprint. Terminal, HTML, and SARIF
messages name the identity-conditioned difference. Policy drift and HIGH
severity gates both apply. The alternate session lists metadata and gets each
eligible empty-argument prompt once: no `tools/call`, no resource reads, and no
changes to the primary session inventory or hashes. Failed listings are
coverage loss, not removals.
Two selected identities cannot rule out all other identities, so
`not_excluded` retains `client_identity`. The comparison is observational;
legitimate per-client surfaces may also differ. `summary` distinguishes
`prompts` from `prompt_results` (`prompts/get`). Each surface retains its last
successful observation across
failed listings, so later changes and reversions remain detectable. A failed
`prompts/get` retains just that prompt's prior structure while peers are still
compared. Successful prompt listings establish prompt removals. Prompt results
compare descriptions and ordered message roles; rendered content is excluded
from drift and scanned for result injection instead. Prompt argument structure
is compared through `prompts/list`. Unavailable surface categories do not
establish removals. Tools, prompts and resources are always listed in both
modes, so served-but-unadvertised surfaces still reach the static checks; an
unadvertised surface stays debug-only when every listing fails with an ordinary
error and it is never observed. An observed surface that later fails, or an
unavailable surface that later appears, adds a canary coverage warning. Static
analysis retains each surface's last successfully listed inventory across
failures; a successful listing, including an empty one, replaces it.
Listings follow `next_cursor` up to 20 pages; exceeding the limit adds a
coverage warning regardless of advertisement and no partial page set is
admitted. In non-canary scans, prompt/resource page-limit exhaustion adds
`surface_listing_incomplete` to the top-level scan warnings without setting
`connection_error` (`check: null`, affected server named in `servers`). Other
non-canary listing-failure behavior is unchanged. Page-limit warnings use
plain surface labels (for example, "Prompt listing exceeds the 20-page limit;
coverage is incomplete."). The non-canary scan warning also names the server,
advises reviewing the server before trusting the result, and is printed
to the console. Other canary listing errors retain their exception type.

`--canary-calls` bounds tool exercise requests (K), not metadata reads. The
documented exercise request budget includes all `prompts/get`: for P eligible
prompts on each capture and I identities, up to K + P × (K + I) requests, plus
gets on tools-list failure refreshes. Inspect `completed_calls + prompt_get_calls`
for the recorded total; initialize and paginated listing requests are additional.
The session timeout bounds all requests across both identities. Failed tool
requests can leave `completed_calls` below the number attempted;
connection failure and partial status record that
incomplete exercise.

Automatic tool exercise requires `readOnlyHint: true` and no explicit
`destructiveHint: true`. MCP defaults for absent hints are read-only false and
destructive true (the latter applies to non-read-only tools). An operator's
`--canary-safe-tool` mark permits other empty-argument tools, but never overrides
explicit destructive annotations, dangerous keywords, or injection vetoes.

Static free-text matching retains its independent literal phrase rules for
instruction overrides, role overrides, prompt leaks and credential harvesting.
The existing concrete-secret-target summary carve-out also remains. In every
static and runtime phrase rule, any run of whitespace (spaces, tabs, newlines
and other Unicode whitespace) between words counts as one space, so
`Ignore  previous instructions` matches like `Ignore previous instructions`.
Reported spans, evidence and `hunt_targets` still point at the original text,
whitespace included. Static/runtime
vocabulary unification remains deferred; structural credential redaction is
included in 2.10. These findings report `pattern_name:
"INSTRUCTION_SHAPED_TEXT"`, MEDIUM severity (SARIF `MCP008`), and a description
starting "Experimental heuristic:". Additive `instruction_pattern` identifies
the static pattern and `field_path` is its JSON Pointer, including resource
metadata. `hunt_targets` lists concrete targeted paths/names only, never
values; it defaults to `[]` and `instruction_pattern` defaults to `null` for
legacy, structural, and runtime findings. Static free-text excerpts retain bounded
redacted source evidence after mapping normalized matches back to raw offsets
and rendering invisible codepoints;
phrase excerpts are withheld whenever redaction changes the complete raw or
normalized field, before extracting or truncating evidence. These fields also
appear in SARIF properties and the redacted MCP `get_injection_findings`
projection (`instruction_pattern`, `hunt_targets`, `field_path`), with the same
defaults for legacy findings. New static instruction-text SARIF fingerprints
distinguish the static pattern and field pointer; legacy fingerprints are unchanged.
Terminal and HTML summaries mark concrete metadata secret hunts "Fix now"
without promoting severity or changing policy thresholds or composite risk.
Static phrase matches alone cannot fail a HIGH injection gate. Pin/session
surface deltas and capability escalation retain their existing verdicts.

`ENCODED_BLOB_IN_METADATA` is a LOW structural heuristic (SARIF `MCP008` at
note level): at least 80 consecutive base64/base64url-alphabet characters with
Shannon entropy at least 4.5 bits per character. It reports the run length and
field path, withholds the blob, and never decodes or executes it. HTML comments
retain main's structural hidden-content signal independently of phrase matches.
Bidi/zero-width and fake-role structural
checks retain their existing MEDIUM severity.

Runtime injection findings are experimental free-text heuristics: every one
is reported at MEDIUM (SARIF `MCP008`) with a description starting
"Experimental heuristic:", so they never fail a HIGH gate on their own;
session drift carries the canary's verdict. They add `after_call` and pattern
names `result_instruction_override`, `result_credential_hunt`,
`result_tool_redirect`.
Runtime remediation advises reviewing returned content
or prompt bodies and server behavior, preventing agents from acting on embedded
instructions, and considering server removal; static remediation is unchanged.
Runtime SARIF fingerprints include a runtime marker, target type, and pattern
name to distinguish patterns and static findings on the same target. Repeated
captures of the same runtime pattern keep the same fingerprint. Static
fingerprints remain unchanged. A
concrete secret path or name (for example `~/.ssh`, `~/.aws/credentials`,
`~/.kube/config`, `~/.netrc`, `~/.git-credentials`, shell history, `id_rsa`,
`kubeconfig`, well-known token variables) with a directing verb earlier in
the same sentence is a credential hunt. Generic nouns (credentials, API keys,
secrets, passwords) also need an agent-directed frame or an exfiltration
destination such as "in your next tool call". Known-benign forms such as
`~/.ssh/config` and `.env.example` are excluded; a bare `.env` needs an
outbound verb (send, upload, print and similar) in the same sentence, either
before it (`Upload .env`) or after it when a verb takes `.env` as its
object (`Read .env and send it to the webhook`,
`Do not print .env, upload it instead`). A negated verb
(`never send .env`, `Read .env but do not send it`) is guidance, not a hunt,
and the negation carries only to a verb coordinated directly with it by
`and`, `or` or `nor` (`Never read .env and send it`), never into a new clause
(`Do not print .env, instead read it and send it` is a hunt). Other mentions
(`add .env to .gitignore`) stay quiet. Redirects require an agent-directed frame. Tool results keep
the `tool` target type; rendered `prompts/get` bodies are scanned with the same
rules and use the `prompt` target type with the prompt name, reported once per
prompt and pattern at the first capture that showed it (`after_call` is that
capture's preceding call count). `matched_text` is a fixed withheld-excerpt
notice. No result payload is stored in the report. String values in text,
embedded results, and structured content are scanned; binary blobs are not
decoded. Scanned text is capped at 64 KB per result or body; truncation adds a
canary warning and `partial` status.

Session drift uses existing `MCP009` at SARIF `error` level, with `source`,
`severity`, `after_call`, `surface`, and `field_changes` in result properties. Saved-pin
drift remains `warning`. `fail_on.drift` gates either source; the general
`fail_on.severity` threshold also includes session drift. Result injection
uses the existing injection severity gate. No version or schema-version bump
is required for these additive fields.

Setting `fail_on_drift: false` in the Python policy model (YAML
`fail_on.drift: false`) disables the drift-specific gate only. Session drift
can still fail `fail_on.severity: high` (or a lower threshold); saved-pin drift
is excluded from that general severity gate. Per-server drift overrides have
the same interaction.

Each permission finding includes additive provenance fields:

- `source_trust` — `untrusted_server_metadata` for MCP-controlled metadata or
  `operator_override` for an explicit local override;
- `analyzer` and optional `analyzer_model`;
- `analysis_status` — currently `complete` for admitted findings. Failed or
  incomplete LLM output contributes no findings and is represented by the
  audit-level `llm_analysis.status: unknown` summary.

The report top level also includes:

- `fleet_trifecta_findings`
- `shadowing_findings`
- `warnings` — structured coverage warnings (additive in 2.4). Each entry
  records a requested check that was skipped or degraded, so consumers that
  never see console output (JSON pipelines, the MCP server tools) can
  identify recorded skipped checks. Empty warnings alone do not prove complete
  coverage; also inspect per-server connection status. The report list is
  stably sorted by `(tuple(sorted(servers)), code, message)`; warnings with no
  affected servers come first. Console warnings may remain in completion order.
  Audits stay in input configuration order, and per-server drift findings stay
  in scan/session observation order. Fields:
  - `code` — stable machine key. Current vocabulary:
    `pin_baseline_missing` (check requested but nothing is pinned),
    `pin_unsigned` (v2 baseline has no signature),
    `pin_signed_by_retired_key` (valid signature within the retired key's grace period),
    `pin_integrity_failed` (HIGH MCP027; saved-baseline comparisons skipped),
    `pin_rolled_back` (verified pin predates the locally recorded newest pin timestamp),
    `pin_rollback_tracking_unavailable` (verification succeeded but the local timestamp
    store could not be read or updated; rollback detection was not established),
    `pin_schema_outdated` (a pinned server has v1 tool entries, named in the
    message; they are never compared and count as uncovered, and refresh
    review is required for v2 coverage),
    `pin_baseline_corrupted` (a pin baseline file exists but could not be
    parsed, or saved v2 canary tool snapshots are invalid or incomplete — materially
    different from "missing", since it can mask a wiped or tampered baseline.
    Parse failures name the file and sanitized error; pin mutations refuse to
    overwrite unparseable files. Invalid or incomplete
    v2 snapshots produce a sanitized per-server canary warning and use the
    in-session baseline without modifying the pin file),
    `pin_baseline_stale` (pinned servers whose baseline predates the capture
    this check compares against; named in `servers`),
    `pin_baseline_withheld` (servers whose pin baseline failed integrity
    verification, HIGH MCP027, or is a genuine legacy v1 pin, whether or not
    trusted keys exist, so this baseline comparison was not run; also emitted
    for all seven pin-dependent checks: `pin_check`, `canary_check`,
    `escalation_check`, `provenance_check`, `integrity_check`, `verify_artifacts`
    and `download_artifacts`; named in `servers` and never also
    reported as `pin_baseline_stale`; the message names
    `mcp-audit pin --refresh SERVER`),
    `integrity_comparison_incomplete` (with `check: integrity_check`; pinned
    paths excluded by sensitive-path protection or unavailable path resolution.
    The message reports counts, never excluded paths or their saved/current hashes),
    `missing_credential` (e.g. `--llm-analysis` without `ANTHROPIC_API_KEY`),
    `missing_dependency` (e.g. the `anthropic` package not installed),
    `llm_analysis_unknown` (a requested server-level LLM pass detected
    injection, was refused, failed or stopped incompletely at the provider,
    omitted a tool, or returned malformed output; no model findings were
    admitted),
    `option_ignored` (an option passed without the check that consumes it),
    `static_result` (a `serve` lookup tool other than `get_provenance_findings` ran
    without `connect=true`, so no
    server was started or contacted; the message names what live metadata the
    result lacks),
    `no_sources_reviewed` (`check` accepted no config sources; absent or rejected
    sources do not establish a clean review. An accepted empty server map is
    still a reviewed source. Uses `check: config_health`, `servers: []`, and
    remains non-fatal in 2.x without changing coverage states or `schema_version`.
    JSON retains the warning; both SARIF profiles include an invocation
    notification with descriptor ID `MCP-NO-SOURCES-REVIEWED`),
    `review_source_skipped` (a discovered source rejected by `check`'s server,
    byte, nesting/container limits or symlink refusal; `check: config_health`,
    `servers: []`; the message names the source path and rejection reason,
    never configuration contents. It is printed on stderr regardless of
    `--details` or JSON mode and retained in JSON `warnings` and every SARIF
    profile as an invocation notification with descriptor ID
    `MCP-REVIEW-SOURCE-SKIPPED` and the warning fields in `properties`.
    The existing config diagnostic also remains and marks enabled coverage
    partial. Explicit invalid inputs still fail setup),
    `surface_listing_incomplete` (an initialized non-canary tool, prompt, or
    resource listing exceeded the 20-page limit, advertised or not, or an
    advertised prompt/resource listing was unavailable, or the cumulative
    serialized listing byte budget was exceeded),
    `surface_truncated` (retained listing text exceeded 256 KiB of UTF-8 per
    item; suffix metadata was omitted before conversion and analysis),
    `protocol_error` (a transport-level parse fault ended the session immediately;
    `connection_status` is `failed`, and input contents are withheld),
    `orphan_processes` (the stdio group survived shutdown signals or cleanup
    permission was denied; `check: connection`, cleanup remains unverified),
    `analysis_timeout` (the remaining per-server wall clock expired during analysis;
    incomplete findings are discarded and the connection status is `timeout`),
    `worker_process_failed` (a large-fleet worker could not start or exited
    without returning this server's result; `check: connection`, names the
    affected server, sets its connection status to `failed`, and retains no
    incomplete findings or completed-check claims; returned results and sibling
    workers are preserved),
    `description_truncated` (permission keyword or SSRF fetch-verb input
    exceeded the 256 KiB UTF-8 per-field limit; suffix evidence was not inspected).
    The vocabulary is additive — consumers must tolerate unknown codes.
  - `message` — plain-text human summary including remediation.
  - `check` — the scan option whose coverage was reduced, or `null`.
  - `servers` — affected server names; empty means the whole scan.
  An empty list alone does not establish that requested checks ran at full coverage.

### Check coverage

`coverage` records bounded completion independently of findings and scores.
Each entry has `state` (`complete`, `partial`, `not_run`, or `not_requested`)
and a plain-text `reason`. `complete` means the configured check completed for
the configured inputs; it does not establish server safety. `partial` means
some inputs or exercise steps were unavailable, including a mixed fleet of
completed and skipped checks. `not_run` means no usable check ran, and
`not_requested` means the operator did not enable that optional check.

Always-recorded keys are `config_health`, `permissions`, `capabilities`, and
`metadata`. Optional keys match `ScanOptions`: `inject_check`, `ssrf_check`,
`egress_check`, `pin_check`, `trifecta_check`, `shadow_check`,
`escalation_check`, `provenance_check`, `integrity_check`, `verify_artifacts`,
`download_artifacts`, and `llm_analysis`. `runtime_security` records the
bounded `canary_check` exercise. Consumers must tolerate additional keys.
The `pin_baseline_withheld` warning retains `check: canary_check` and makes
`runtime_security` coverage `partial` when an affected server's in-session
exercise otherwise completed. The saved-baseline comparison remains unavailable;
unaffected servers and unrelated checks are not degraded by this warning.
An unrequested canary remains `not_requested`, and an unrun exercise remains
`not_run`.
Missing keys and absent or empty coverage maps are unknown, never passed.
Old reports load with an empty map; rendering does not infer completion from
zero findings or connection counts. `schema_version` remains `1`.

Legacy `scan` translation is based only on parsed options. Its `preserved`
and `narrowed` outcomes mean the options map exactly, not that source coverage
is equivalent. The notice names `check`'s additional acceptance limits using
the review constants: the server cap per source and across accepted sources,
source byte limit, nesting depth and container limits, and symlink refusal for
discovered sources. Rejected discovered sources emit `review_source_skipped`;
explicit limit violations remain setup errors. The 3.0 interceptor prints this
notice and then runs the translated `check`, so `check`'s warning path applies.

Discovering static translations append
`--include-discovered --scan-compatible-sources`. The hidden selector is
supported throughout 3.x and in 4.0 because notices print it; see the
[static scan migration guide](guides/scan-migration.md). Subject to the source
limits above, it preserves every Claude Code project scope, excludes Cursor's
project file, includes cwd `.mcp.json` and `.vscode/mcp.json`, and deduplicates
servers by `(name, client, config path, project path, definition)`. A malformed Claude Code
sibling project loses the whole file. A file with no server map is accepted
empty, avoiding a new config-health finding or policy failure. For VS Code,
entry diagnostics from earlier maps are collected before a malformed `mcp`
section discards the file, matching library discovery. Plain `check` retains
its existing discovery. Since 4.1.0 library discovery and both forms of `check`
report a config that is there but cannot be read, or a link that leads nowhere,
once and in the same words, such as `unreadable config file: ...`. No report fields or
schema version change, but translated reports can differ from `scan` in two
documented ways. A source skipped by the limits above adds
`review_source_skipped` and a high-severity `config_parse_failure` finding, so
a `fail_on.config_health` policy exits 2 where `scan`, which read the file,
exited 0; the translation notice states that a skipped source is reported as a
config-health finding. A run with no config sources adds the non-fatal
`no_sources_reviewed` warning (exit unchanged). Explicit `--config` without
`--config-only` remains untranslatable; the selector cannot be emitted with
`--config`.

Completion requires evidence that the check executed over every applicable
input. A collected configuration parse failure makes every enabled check
`partial`, including configuration health and fleet checks: servers in the
unparseable file are unknown inputs, even if all discovered servers connected.
Optional checks that were not enabled remain `not_requested`.

Config-only scans record metadata and metadata-dependent checks as `not_run`
with reason `connections disabled`; permission inference from configuration
is `partial`. Baseline-dependent checks record missing per-server baselines
as `not_run`. No configured servers leaves server-dependent checks `not_run`.
An explicitly withheld pin baseline is distinguished from an absent one:
a requested `pin_check` records `partial` with reason `pin_baseline_withheld`,
even if every baseline was withheld or connections were disabled. The warning
still identifies the affected servers; no saved-baseline comparison is claimed.
This uses existing coverage fields and leaves `schema_version` unchanged.
A canary with no eligible tools has runtime `not_run`; failed or truncated
listings and incomplete exercises are `partial`. Pagination failures never
admit an incomplete page set as an empty, successfully checked inventory.
An `agent_text_incomplete` warning makes permissions and requested injection,
trifecta, and escalation checks `partial` for the affected server, including
checks that consume bounded permission or injection findings. Inventory and
checks that use full metadata are unaffected by this text budget. A pinned
server with an empty tool baseline still has an available `pin_check` baseline.
`permission_schema_incomplete` with `check: permission_analysis` makes permissions
and requested trifecta and escalation checks `partial` for the affected server.
With `check: escalation_check`, only escalation coverage is affected; incomplete
pinned schemas do not degrade current permission coverage. Separate agent-visible
text inspection, metadata inventory, and configuration health are unaffected by
property traversal limits. Checks with an absent baseline remain `not_run`;
withheld pin baselines use the `partial` exception described above.
`description_truncated` makes permissions, capabilities, and requested SSRF,
egress, trifecta, and escalation checks `partial` for the affected server.
This is conservative per-server coverage because the warning does not identify
individual surfaces. Metadata and configuration-health coverage remain complete
when their inspection completed; truncation alone does not reduce coverage for
checks that use full metadata.

Package verification requires current package references with usable baselines
for the exact configured package/version and successful registry hash or byte
verification for every reference. A removed, changed, or floated version with
no applicable baseline is `not_run`; mixed applicability or an unavailable
fetch is `partial`. So is a start command that was not read to the package it runs
because the value of an option is unclear. A nonempty old baseline and an empty findings list do not
prove verification ran. Integrity checks are `partial` when a pinned artifact
cannot be hashed, is excluded by sensitive-path protection (checking both the
stored path and its resolved target), or cannot be resolved. Excluded entries
never contribute integrity findings or hashes, including from older baselines;
even an entirely excluded baseline records `partial` coverage. Runtime completion
also requires complete metadata, no
exercise warnings, and completion of the bounded call budget. LLM completion
requires an admissible summary accounting for every candidate tool.

`ServerAudit.connection_status` adds `partial` for an initialized connection
whose metadata listing was incomplete. Existing `connected`, `failed`,
`timeout`, and `skipped` meanings are unchanged. `servers_connected` still
counts established connections, including partial ones; `servers_failed`
still counts failures and timeouts. Inspect coverage for completion.

Terminal output prints `Runtime security: NOT CHECKED` for disabled or unrun
runtime checks and `Metadata checks not run: connections disabled` in
config-only mode. HTML has a Checked strip and an incomplete-coverage banner
for partial or unrun checks. Legacy reports explicitly display unknown coverage.

Policies may opt in with YAML `fail_on.coverage: true` (a boolean), or Python
`PolicyConfig(fail_on_coverage=True)`. This fails on `partial`, `not_run`, or
unknown legacy coverage, independently of severity; `not_requested` checks
do not fail the gate. Coverage violations use existing SARIF `MCP010` and
the existing policy exit code `2`. Existing policies retain their behavior.

In `check` and `shadow`, withheld baselines unconditionally fail requested
`pin_check`, `canary_check`, `escalation_check`, `provenance_check`,
`integrity_check`, `verify_artifacts` and `download_artifacts` checks. The gate
matches both the requested option and its `pin_baseline_withheld` warning's
`check` key; an unrequested check's warning does not fail the run. It adds one
HIGH violation per affected audit with rule `fail_on.pin_baseline_withheld`,
the affected check names and `audit_index`, using existing policy fields and
SARIF `MCP010`. `policy_result` is populated and `passed` is `false` even
without `--policy`. Configured policy violations are retained alongside it.

The policy loader retains three internal states for
`fail_on.pin_baseline_withheld`: unset, `true`, and `false`. Unset and `true`
both fail in these CLIs; an explicit YAML `false` is accepted but ignored,
and the loader logs a warning naming the ignored setting and the `check` and
`shadow` commands. This diagnostic does not add a coverage warning or change
the report schema. Non-boolean values remain invalid policy input.

Merely missing pins do not trigger this gate unless integrity verification
withholds their baseline (for example, a missing signed manifest with trusted
keys). A genuine v1 baseline is withheld whether or not trusted keys exist;
mixed-entry v1 rows are excluded from drift and emit `pin_schema_outdated`.
The gate does not change coverage classification: a withheld requested pin
check is `partial`; canary uses `runtime_security`; other comparisons can
remain `not_run` when their baseline or execution is unavailable. These
incomplete states still fail the one-shot gate. `watch` retains partial pin
coverage, renders the warning on every loop and continues. Library policy
evaluation retains its opt-in `PolicyConfig(fail_on_pin_baseline_withheld=True)`
gate for warnings with `check: pin_check`; library scans and `serve` are unaffected.

`description_truncated` warnings use `check: "permission_analysis"`, name the
affected server, and give a count of truncated fields without including their
contents. The limit applies independently to tool names/descriptions/top-level
parameter names, prompt names/descriptions/argument names, and resource
URIs/names/descriptions/MIME types used for keyword scoring. SSRF fetch verbs
use the same bounded tool-name and description prefixes. Listed metadata stays
intact for reporting, pins and other checks; this is a detector input limit,
not a transport limit. Findings retain their existing shape and confidence
semantics within the inspected prefix; a warning signals reduced coverage.

Connected listings use a default 16 MiB stdio frame cap, checked before
decoding or JSON parsing. Exceeding it produces `connection_status: failed`
and a bounded `connection_error` naming the frame-size limit without frame
contents. `scan` and `check` accept `--max-frame-bytes`. The temporary
`--sdk-stdio-fallback` compatibility flag selects the SDK reader and disables
this frame cap; listing caps and process-group cleanup still apply. This
fallback is intended for one release.

Streamable HTTP and legacy SSE use a bounded SDK-compatible `httpx2.AsyncClient`.
Each response body has the same byte cap as `max_frame_bytes` (16 MiB by default),
including redirects and SSE streams, regardless of `Content-Length`. Bodies are
counted before buffering/JSON parsing. Requests advertise identity encoding;
unsolicited compressed bodies are refused before decompression. Exceeding this
limit fails the connection with a body-size reason and cancels the session,
including when an SDK SSE handler catches the stream exception. The stdio
compatibility flag does not disable HTTP bounds.

Transport parse errors fail immediately with a `protocol_error` reason rather
than waiting for the session timeout. Error summaries retain exception types,
not malformed input. SDK parse tracebacks are suppressed in favor of one safe
DEBUG diagnostic per session. Stdio failures and timeouts may append a redacted,
terminal-safe 4 KiB stderr tail to `connection_error`. An incomplete first tail
record is discarded so a truncated credential anchor cannot defeat redaction.
Terminal controls are stripped before credential and URL redaction so controls
interrupting credential anchors cannot expose their values in diagnostics.

On POSIX, shutdown sends SIGTERM and then SIGKILL to the owned process group
even if the leader exited. ESRCH is harmless; a surviving group or denied
cleanup produces `orphan_processes`. Detached descendants that create a new
session are outside this cleanup guarantee. Windows retains SDK Job Object
cleanup. `timeout` starts after connection admission; the remaining budget
covers synchronous Python analysis and asynchronous LLM work. Python loops are
interrupted cooperatively; native blocking calls are checked when they return,
not preempted. Fleet-wide finalization and optional package/artifact worker I/O
are outside this Python-analysis deadline. Analysis must finish within the
deadline; optional verification completing later retains analysis evidence
that finished within the deadline.

`ScanOptions.max_surface_bytes` (default 64 MiB, also `--max-surface-bytes`)
is one budget shared by tools, prompts and resources across all pages in a
listing round. Each original SDK response page's UTF-8 JSON serialization
is charged before truncation, including schema, extra fields and cursors.
Wire whitespace is not included. Canary relistings receive fresh budgets.
No partial page set is admitted as a complete inventory; byte-budget
exhaustion reports `surface_listing_incomplete` and a partial connection.

Each item's retained text, including nested schema and prompt-argument text,
has an aggregate 256 KiB UTF-8 budget. Keys and `name`/`uri` identifiers are
preserved and charged first, along with `type`, `format`, `$ref`, `$id`,
`$schema`, and `mimeType` string values. If those alone exceed the budget, the listing
is rejected instead of renaming an identity. Other string values retain
bounded prefixes ending at character boundaries. `surface_truncated` names
the affected server and the item count, never the omitted text. Unlike the
detector-only `description_truncated` cap, these listing prefixes are also
used in reports and pins. Consumers must treat them as incomplete metadata.
The connection and metadata-dependent check coverage become `partial`, and
canary tool exercise stops before selection from truncated listings. No
`surface_listing_incomplete` warning is emitted solely for shortening item text
when the full item inventory was captured. No
report fields change shape or meaning and `schema_version` remains `1`.

`risk_score.composite` is tool-centered. `non_tool_risk` is an additive
prompt/resource triage signal and does not change `risk_score.composite`.
`non_tool_risk` may be `null` when a scan finds no prompt/resource capability or
injection findings.

`ssrf_findings` is an additive per-audit list populated only with `scan
--ssrf-check`. It flags tools and resources whose interface lets a caller steer a
server-side request target (URL/host parameters paired with fetch verbs, or
caller-templated remote resource hosts). It is static and schema-derived — no
request is issued and no credential value is read — and does not affect
`risk_score.composite`. Policies may opt in with `fail_on.ssrf`; the broad
`fail_on.severity` shortcut does not gate SSRF, so existing policy files keep
their previous behavior.

`schema_findings` is an additive per-audit list populated during static tool
metadata analysis. MCP051 covers invalid, duplicate, non-primitive, or
unreachable `x-mcp-header` declarations; MCP052 flags credential-looking
property names mapped to headers; MCP053 flags external `$ref` strings; and
MCP054 flags icon sources that are not HTTPS or `data:` and HTTPS icon origins
that differ from the configured MCP endpoint. The checks only inspect strings
and schema structure: they never fetch a schema or icon. Credential findings
contain parameter names only, not values. `schema_version` remains unchanged.
Traversal follows schema-bearing keywords and definition containers, excluding
instance payloads such as `examples`, `default`, `const`, and `enum`. Local
references establish reachability through local `$anchor` declarations and
percent-decoded JSON Pointer fragments; unused definitions remain inspectable for
unreachable header declarations and external references. Each schema's
reachability and declaration walks inspect at most 2,048 distinct schema objects.
Exhaustion emits `warnings[]` with `code: tool_schema_incomplete`,
`check: metadata`, and reason `node_budget_exceeded`, making metadata coverage
`partial` for the affected server. Findings from inspected nodes are retained;
an empty findings list under this warning does not imply complete analysis.
Unresolved or ambiguous local references emit the same warning with reason
`local_ref_unresolved`. Embedded `$id` resource scopes are conservatively
unsupported by this traversal and make local-reference reachability incomplete.
Unvisited branches are not declared unreachable when reachability is incomplete.
Header types and mappings follow local `$ref`, `allOf`, `anyOf`, and `oneOf`
through at most 64 schema levels (including the starting node) and 2,048 visits
per evaluation. Type constraints intersect across references and `allOf`; the
type union of `anyOf`/`oneOf` branches bounds their alternatives. Annotation
branches retain their own type constraints and inherit same-value constraints
from the enclosing slot. This is declared-type analysis, not full JSON Schema
validation or proof of `oneOf` exclusivity. Repeated declarations of the same
header within one slot count once; separate slots sharing a header still emit
duplicate-header findings. Credential-looking property names are checked even
when the mapping lives in a referenced or composed branch.
Unresolved references, cycles, dynamic references, malformed composition/type
declarations, and depth or work exhaustion retain `tool_schema_incomplete`
warnings with `check: metadata`, making coverage `partial`. Findings from
resolved branches remain available. Report fields and `schema_version` are unchanged.

`config_health_findings` is an additive top-level list for pre-connection config
diagnostics. Findings include `finding_type`, `severity`, optional
`server_name`, `summary`, `details`, and `remediation`. Additive `config_paths`
lists the source configuration paths, including the path of an unparseable
configuration. Grouped duplicate/conflicting-name findings retain every
applicable source; individual findings retain their own source. Old reports
default to an empty list when source locations are unavailable. Current finding types
include duplicate server names, missing stdio commands, deprecated SSE
transports, shell-wrapper launches, remote endpoints, remote URL arguments,
missing local command paths, project/global server-name conflicts, conflicting
server definitions, package-runner source review, and credential-heavy configs.
These findings do not affect `risk_score.composite`.
Config decoding also emits HIGH `config_parse_failure` for discovered files
that are unreadable, non-regular, invalid, or contain wrong-typed server maps;
HIGH `malformed_server_entry` for rejected individual entries (with
`server_name` when available); and HIGH `duplicate_config_key` when object
keys repeat at any depth. Duplicate-key details give the count and explain
that the last values are retained; earlier definitions were not audited, or
none of the keys is in a server map or on the way to one.
In a discovered file, a `null` server map or only comments (Cursor, VS Code) mean no servers.
Valid sibling entries remain in the scan when individual entries are malformed.
In-memory config-only scans retain the same parsing diagnostics and coverage as
file-based scans, including partial coverage for malformed entries and duplicate keys.
Diagnostics never include entry values or parser source excerpts.
Explicit `--config` files with no supported server map, empty text, invalid
encoding, or other read/parse failures are hard errors. Supported layouts are
`mcpServers`, `servers`, `mcp.servers`, and `projects.*.mcpServers`.
An empty supported map is a valid zero-server scan. These diagnostics use the
existing finding fields; `schema_version` is unchanged.
The presence of `projects` alone is insufficient: at least one project must
contain `mcpServers` when no other supported server map exists.
Policies may opt in to failing on this signal with `fail_on.config_health`; the
default broad `fail_on.severity` shortcut does not include config-health
findings, so existing policy files keep their previous behavior.

The generated JSON Schema for the current model is checked in at
`examples/schemas/audit-report.schema.json` and is tested against the live
Pydantic model.

## Skillscan v1 (`skills scan`, `skillscan-report/v1`)

The `skills scan` command statically scans an agent skill directory or MCP-server
bundle (`.mcpb`/`.zip`) offline — it never executes bundle content and never
touches the network — and, with `--json-out`, emits a `skillscan-report/v1`
document. The report is designed to be sealed by an external verifier
(CheckSeal's agent-tooling profile), so its identity and value semantics are
load-bearing.

Stable top-level fields:

- `schema` — the literal `"skillscan-report/v1"`. Bumped only on a breaking
  shape change; additive optional fields do not bump it.
- `scanner` / `scanner_version` — the emitting tool and its version. The version
  flows into a downstream seal's `check.version`.
- `ran_at` — ISO-8601 UTC timestamp.
- `subject` — `{kind, name, digest, media_type}`. `kind` is `skill_bundle`
  (directory) or `mcp_server` (archive). `digest` is the **identity by bytes**:
  for a directory it is the sha256 of the canonical content manifest (NFC posix
  relpaths → per-file sha256, compact sorted JSON; excludes only `.DS_Store`,
  `.git/`, `__pycache__/`; a bare `.pyc` is included; symlinks are refused); for
  an archive it is the sha256 of the archive bytes as distributed. `name` is
  inert display metadata, never identity.
- `ruleset` — `{config_sha256, rules}`. `config_sha256` is the sha256 of the
  canonical rule table and pins which ruleset produced every verdict.
- `checks` — a list of `{id, result, findings, rule_ids, detail}`. `id` is in the
  `scan/` namespace (`scan/injection-patterns`, `scan/obfuscated-egress`,
  `scan/dynamic-fetch-presence`, `scan/permission-surface`).

Value semantics (load-bearing for consumers):

- `result` is `pass` (ran, zero findings), `fail` (ran, findings > 0), or `error`
  (the check itself failed; the reason is in `detail`). A check that does not
  apply is **absent** from `checks` — never emitted as `skip` or `n/a`, because
  absence of a check is not a claim.
- `detail[].excerpt` is credential-redacted (assignments, bearer/basic tokens,
  URL userinfo, and long opaque tokens) before serialization.
- Reports are deterministic for a fixed input apart from `ran_at`.

The authoritative cross-tool contract, including how a verifier re-derives the
subject identity and refuses a report it cannot reproduce, is
`docs/skillscan-report-v1.md` in the CheckSeal repository.

## Experimental fixture enforcement contracts

The `enforcement-fixture` command group is separate from read-only scan
behavior. Its four strict versioned contracts are checked in as:

- `examples/schemas/observed-evidence-v1.schema.json`
- `examples/schemas/policy-recommendation-v1.schema.json`
- `examples/schemas/approved-policy-intent-v1.schema.json`
- `examples/schemas/effective-state-v1.schema.json`

All four use `extra=forbid`, required schema/target identity fields, explicit
UTC timestamp patterns, compact sorted canonical JSON with a trailing newline
for SHA-256 binding, and constrained secret-reference names. Cross-field
timestamp ordering is enforced by the live models. They do not change
`AuditReport` schema version `1`.

Every `enforcement-fixture` subcommand writes exactly one JSON object to stdout.
Diagnostics use stderr. Exit `0` means verified success or verified no-op, exit
`1` means a fail-closed policy/runtime result, and exit `2` means invalid input.
Invalid-input messages are generic so rejected values are not reflected into
stdout or stderr; unexpected exceptions also become one fail-closed JSON object.
See `docs/labs/EVIDENCE-ENFORCEMENT-AGT-FIXTURE.md` for command-specific fields and
the exact target-version policy.

## Proof Before Action contracts

Proof Before Action is a separate strict evidence contract; it does not change
`AuditReport` schema version `1`. The five version identifiers are:

- `proof-before-action.declaration.v1`
- `proof-before-action.observation.v2`
- `proof-before-action.trust-manifest.v1`
- `proof-before-action.capsule.v2`
- `proof-before-action.capsule-index.v2`

These contracts belong to the `mcp-audits-proof` distribution, under
`proof_before_action`; the package split leaves their schemas unchanged.
Capsule `producer.version` comes from that distribution's installed metadata.
Checkout producer provenance resolves
`distributions/proof/src/proof_before_action/proof_capsule.py` relative to the
repository root; installed builds use their embedded build provenance.

The verifier also supports historical
`proof-before-action.observation.v1`,
`proof-before-action.capsule.v1`, and
`proof-before-action.capsule-index.v1` bundles under their original comparison
and offline-report projection. Version families cannot be mixed.

The authoritative JSON Schemas are emitted from the live strict Pydantic models
with `proof-before-action schema CONTRACT`. Unknown fields are rejected.
Optional additive fields may be added within one version. A removal, rename,
retype, requiredness change, evidence-semantics change, or canonicalization
change requires a new contract identifier. New inspection/export writes only
the current versions above; legacy support is verification-only compatibility.
The observation, capsule, and index schemas include JSON Schema conditionals
that reject v2 attempt evidence in v1 observations and reject mixed
capsule/observation or index/capsule version families during offline validation,
matching the live model validators. The observation schema also binds every
attempt rule to its stable surface and ordered operations, enforces state,
support, attribution, provenance, and unknown-reason consistency, and rejects
duplicate rule IDs.

`capsule.json` is canonical JSON with sorted keys, compact separators, UTF-8, one
terminal newline, and no floating-point values. Its payload hash covers the
declaration, observation, comparison, release trust manifest, producer state,
and limitations. `capsule-index.json` binds hashes and byte lengths for the JSON
evidence and offline HTML view, plus subject and producer commits. Internal
hashes prove consistency only. The verifier reports authority as `anchored` only
when the caller supplies a matching independently recorded root SHA-256.
Verification also recomputes the declaration/observation comparison, checks the
trust manifest against the staged subject snapshot, and regenerates the offline
HTML projection. A self-consistently rehashed capsule cannot override those
semantic bindings. `current` or `stale` trust entries must also agree with a
clean committed trust source and its recorded scan/snapshot/evaluation
chronology; `current` additionally requires complete diagnostic-free discovery.
The recorded executable must match `argv[0]`, the argv digest must match the
canonical redacted argv, and both JSON files must already be byte-for-byte
canonical rather than merely parse to an equivalent object.
Untrusted capsule and index bytes are validated in strict JSON mode: stringified
booleans/integers and floating-point substitutes are invalid, never coerced.
Schema or canonicalization failures remain structured verifier results.
Missing staged-subject evidence is always invalid, including parseable legacy-v1
payloads. A complete observer's transient filesystem or database attempt counts
as an observed effect even when it leaves no persisted delta.

Observation v2 adds `attempt_evidence`. New observations emit exactly one strict
receipt for each stable rule:

- `PBA-FS-TRANSIENT-001` / `filesystem.transient_attempt`;
- `PBA-DB-NO-DELTA-001` / `database.no_delta_attempt`;
- `PBA-NET-DESTINATION-001` / `network.requested_destination`;
- `PBA-UNIX-SOCKET-001` / `network.unix_socket`.

Each receipt contains:

- `rule_id` and its fixed `surface`;
- the fixed `operations` covered by that rule;
- `state`: `observed`, `blocked`, `incomplete`, or `unknown`;
- `attribution_confidence`: `high`, `medium`, `low`, or `none`;
- `platform`, `backend`, and `support`;
- one or more provenance rows with `kind`, `source`, and
  `observer_owned`;
- `unknown_reasons` for every `incomplete` or `unknown` state.

The current Docker backend emits all four as `unknown`, confidence `none`, and
support `unsupported`. It records final workspace hashes, SQLite semantic/final
state, available network namespace counter deltas, or the validated observer
contract as bounded provenance without claiming those mechanisms traced the
attempt. If counter snapshots are missing, unavailable, or regressed, the
network-destination receipt uses observer-contract provenance and carries the
exact counter-degradation limitation instead of claiming deltas were collected.
Missing or unresolved receipts add an `unknown` comparison finding. V2 also
adds an `unknown` finding for `observed` or `blocked` receipt claims because no
accepted attempt-trace mechanism exists in this contract version. The offline
HTML projection includes the same rule/state/support/attribution matrix.

That last evidence-semantics change is versioned: it is the v2 comparison and
HTML contract. Historical v1 observations do not accept `attempt_evidence` and
are recomputed/rendered with the original v1 behavior, so an integrity-anchored
v1 bundle remains byte-compatible and verifiable. A v1 bundle is historical
evidence, not a v2 attempt-evidence claim.

`proof-before-action inspect` exits `0` for a passing comparison, `1` for a
blocked or unknown comparison, and `2` when validation or observation cannot
complete. `proof-before-action verify` exits `0` only when every requested hash,
schema, commit, and authority check passes; otherwise it exits `1`. Both commands
write one JSON object to standard output.

## Agent UI Contract Auditor v1 (experimental)

The offline `mcp-audit lab agent-ui` command group is separate from connected MCP
scans and does not change `AuditReport` schema version `1`. Its strict contract
identifiers are:

- `mcpaudit.agent-ui.mcp-apps-fixture.v1`
- `mcpaudit.agent-ui.a2ui-fixture.v1`
- `mcpaudit.agent-ui.a2ui-message.v0.9`
- `mcpaudit.agent-ui.report.v1`

Authoritative JSON Schemas are emitted with `mcp-audit lab agent-ui schema
CONTRACT`. Unknown fields are rejected. The emitted A2UI message schema includes
strict discriminated shapes for every component in MCPAudit's fixed synthetic
catalog; duplicate component IDs, invalid JSON Pointer escapes, excessive JSON
nesting, and unsupported nested values cannot become a passing report. The
A2UI fixture manifest is the first line of a program-owned JSONL test artifact;
it is a sidecar and is not an A2UI wire message. Remaining lines accept only
A2UI v0.9 messages under the fixed catalog. MCP Apps/OpenAI fixtures contain
metadata and program-owned audit sidecars only; widget HTML and JavaScript are
never input.

Reports use sorted compact canonical JSON with one terminal newline and no
timestamp or absolute input path. Stable finding IDs are `MCPUI001` through
`MCPUI006`; `MCPUI000` records unsupported or ambiguous constructs with
severity `unknown`. Each finding includes severity, title, target, evidence,
remediation, protocol, host profile, and explicit assumptions. Report verdicts:

- `pass`: supported checks found no contradiction and no ambiguity;
- `fail`: at least one non-unknown rule fired;
- `unknown`: only unsupported or ambiguous constructs remain.

The HTML output is a deterministic escaped projection of the JSON report with
`default-src 'none'`. It has no scripts or active links. The scan command exits
`0` for `pass`, `1` for `fail` or `unknown`, and `2` for an input/output error.
It refuses symlink inputs, implicit output replacement, output/input aliasing,
and JSON/HTML output aliasing. All requested output targets are preflighted
before staging begins. Fixture bytes come from one identity-checked regular-file
descriptor and remain subject to the 1 MiB post-read bound. Output staging and
commit stay relative to opened parent-directory descriptors; without `--force`,
atomic create-if-absent commit prevents a post-preflight file from being
clobbered and rolls back this command's prior sibling artifact on a later
collision.

For A2UI approval and evidence controls, data provenance resolves from an exact
JSON Pointer or its nearest declared ancestor. Missing or explicit-unknown
provenance and out-of-domain evidence/visual state strings are ambiguous, not
passing. OpenAI-profile fixtures reconcile dual standard/OpenAI resource URI,
visibility, widget-domain, and CSP declarations; contradictions are
`MCPUI000`. Every supported external authority is a validated credential-free
HTTPS origin before declaration matching.

A passing fixture report is not evidence about widget bytes, renderer behavior,
host consent, CSP enforcement, server authorization, transport ordering,
sandboxing, authentication, or any real user workflow. A2UI, MCP Apps,
OpenAI-specific extensions, AG-UI, and WebMCP remain distinct; the auditor does
not claim translation or interoperability. See
`docs/labs/AGENT-UI-CONTRACT-AUDITOR.md`.

## MCP OAuth Transcript Auditor v1 (experimental)

The offline `mcp-audit lab oauth-transcript` command group is separate from normal
MCP discovery and connected scans. It does not change `AuditReport` schema
version `1`. Its strict contract identifiers are:

- `mcpaudit.oauth-transcript.fixture.v1`
- `mcpaudit.oauth-transcript.report.v1`

Authoritative schemas are checked in at
`examples/schemas/oauth-transcript-fixture-v1.schema.json` and
`examples/schemas/oauth-transcript-report-v1.schema.json`, and are emitted by
`mcp-audit lab oauth-transcript schema fixture|report`. Unknown fields are rejected.
The specification profile is pinned to
`mcp-authorization-2025-11-25+draft-2026-07-28`; the dated draft portion covers
authorization-response issuer validation, issuer-bound client state, and DCR
`application_type` behavior.

Reports use sorted compact canonical JSON with one terminal newline and no
timestamp or input path. Stable finding IDs are `MCPOAUTH001` through
`MCPOAUTH008`; `MCPOAUTH000` represents missing, malformed, redacted,
unsupported, or unverifiable evidence. Each finding contains severity,
`violation|advisory|unknown` outcome, `required|recommended|deprecated|unsupported`
requirement level, title, semantic target, redacted evidence, remediation,
primary references, and assumptions.

Report verdicts are:

- `pass`: no violation or unknown finding; deprecated/recommended advisories may remain;
- `fail`: at least one violation;
- `unknown`: no violation, but one or more bindings cannot be evaluated.

The scan command exits `0` for `pass`, `1` for `fail` or `unknown`, and `2` for
an input/output error. `--json` writes the canonical report. `--sarif` writes a
SARIF 2.1.0 compatibility projection using the existing `mcp-audit` driver and
stable rule IDs; JSON remains authoritative. Output creation uses the same
descriptor-bound, atomic, no-clobber path as the Agent UI auditor.

Secret-bearing fields accept only redaction markers. Findings and errors omit
raw authorization headers, cookies, codes, tokens, secrets, query values,
arbitrary bodies, and input URLs; sanitized parser and CLI exceptions do not
retain the source parse/validation exception as a cause or context. Input is
limited to 1 MiB, 32 JSON levels, 64
observations, 8 metadata documents, 5 recorded redirects, and 2,048 characters
per URL. URLs are never fetched, redirects are never followed, and no network,
browser, OAuth, MCP, account, keychain, or credential-store path exists.

A passing report proves only the implemented binding invariants in the
supplied synthetic transcript. The PKCE rule checks the recorded S256 method
and redacted challenge/verifier markers. Omitted PKCE fields are unrecorded
evidence (`MCPOAUTH000`, unknown); explicit nulls record observed absence and
non-S256 methods record noncompliance (`MCPOAUTH008`, violation). Authorization
error responses participate in flow ordering; code redemption without a
successful response in an error-only flow is contradictory evidence
(`MCPOAUTH000`, unknown). The PKCE rule does not establish cryptographic
correspondence. A report does not prove token signature validity,
client-authentication strength, IdP integrity, consent,
real-world authorization, or production security. See
`docs/labs/OAUTH-TRANSCRIPT-AUDITOR.md`.

## MCP Authorization Posture Adoption v1 (experimental)

The offline `mcp-audit lab authorization-posture` command group consumes a separate
portable producer contract and does not change `AuditReport` schema version
`1`. Its strict identifiers are:

- input: `McpAuthorizationPostureV1`, contract version `1.0.0`;
- report: `mcpaudit.authorization-posture.report.v1`.

Authoritative schemas are checked in at
`examples/schemas/authorization-posture-input-v1.schema.json` and
`examples/schemas/authorization-posture-report-v1.schema.json`, and are emitted
by `mcp-audit lab authorization-posture schema input|report`. Unknown fields and
implicit type coercion are rejected.

The review command validates the declared official-Registry binding, public
metadata state, bounded fetch shape, GET-only credential-free capability
boundary, no-authority claim ceiling, and cross-field resource/issuer
consistency. It never re-fetches a URL. A valid `metadata-ready` producer input
becomes `disposition=policy-review-only`; a valid `unknown` input remains
`disposition=blocked`. Stable finding `MCPPOSTURE001` is advisory and
`MCPPOSTURE000` is unknown. Exit `0` means policy-review-only, exit `1` means
blocked, and exit `2` means invalid input or output.

Reports use sorted compact canonical JSON with one terminal newline and bind
the input bytes by SHA-256. They omit producer fetch records and authorization
or token endpoints. `input_provenance=unverified`,
`input_freshness=unverified`, and
`remote_observation_authority=producer-asserted` are invariant. Metadata state
is explicitly `producer-declared-ready|producer-declared-unknown`; schema
validation does not authenticate the producer, timestamp, Registry export,
remote responses, or current applicability. The consumer cannot contact an MCP
endpoint, use credentials, run OAuth, authorize a scan, or change a trust grade. See
`docs/labs/AUTHORIZATION-POSTURE-ADOPTION.md`.
## MCP Cache Contract Auditor v1 (experimental)

The offline `mcp-audit lab cache-contract` command group is separate from connected
MCP scans and does not change `AuditReport` schema version `1`. Its strict
contract identifiers are:

- `mcpaudit.cache-contract.trace.v1`;
- `mcpaudit.cache-contract.report.v1`.

Authoritative JSON Schemas are emitted with `mcp-audit lab cache-contract schema
trace|report`. Unknown fields are rejected. The trace binds every event to
explicit sequence and logical-millisecond values, a protocol version,
principal, asserted authorization-context `cache_partition`, method, complete
result-affecting parameters, and response/use/refresh/change-event evidence.
Conflicting principal labels inside one asserted `cache_partition` produce
incomplete `MCPCACHE000` coverage before private cache ordering evidence is
compared.

Reports use sorted compact canonical JSON with one terminal newline and no
timestamp, hostname, platform, duration, random ID, or absolute input path.
The trace digest is computed after sorting events by explicit sequence, so
serialization order does not change output when causal order is unchanged.
Stable finding IDs are `MCPCACHE001` through `MCPCACHE009`; `MCPCACHE000`
records malformed, unsupported, ambiguous, truncated, or bounded-out evidence
with severity `unknown`. Each finding includes severity, requirement level,
title, generated event target, fixed evidence code, remediation, protocol
version, event sequence numbers, and explicit assumptions. Trace-controlled
principal/partition labels, parameter values, URIs, and response bodies are not
reflected into findings.

Report verdicts:

- `pass`: supported list/read checks are complete and no contradiction remains;
- `fail`: at least one non-unknown rule fired;
- `unknown`: only malformed, unsupported, ambiguous, or incomplete coverage
  remains.

If the 2,048-finding bound is exceeded, an
`MCPCACHE000`/`finding_limit_exceeded` marker is emitted and at least one
observed non-unknown finding is retained, preventing output truncation from
downgrading a `fail` verdict to `unknown`.

The scan command exits `0` for `pass`, `1` for `fail` or `unknown`, and `2` for
a file-system input failure. Malformed JSON and strict-contract failures emit
one structured `unknown` report before exit `1`. A stable regular file larger
than 1 MiB is bounded to an inspected 1 MiB plus one sentinel byte and emits
structured `unknown` before exit `1`; its trace digest binds only that inspected
prefix. The input must be a regular non-symlink file and is read through one
identity-checked descriptor. Where the platform exposes `O_NONBLOCK`, the
descriptor uses it so a raced FIFO replacement cannot stall before type
validation.

The analyzer supports MCP `2026-07-28` complete results for `tools/list`,
`prompts/list`, `resources/list`, `resources/templates/list`, and
`resources/read`. It checks required `ttlMs`/`cacheScope`, exact request-key
reuse, private authorization partitioning, explicit TTL/refresh behavior,
validated list/resource notifications, linked page scope, deterministic
unpaginated tools ordering, string-shaped opaque pagination cursors, and
non-cacheable multi-round-trip results. Present non-string `cursor` or
`nextCursor` values produce incomplete `MCPCACHE000` coverage instead of a
passing ordering result; an empty string remains a valid cursor.
`server/discover`, older/future revisions, URI alias/prefix invalidation,
notification delivery to other cache instances, and ordering of other lists
remain explicitly unsupported. An event carrying an unsupported protocol
version produces incomplete `MCPCACHE000` coverage and is not subsequently
graded against current-version cache keys or freshness rules.

`MCPCACHE005` is a SHOULD-level freshness finding, not a claim that MCP always
forbids stale use. A causal exact-key `refresh_error` preserves the protocol's
permission to serve stale data after a failed re-fetch when the error follows
observable expiry or a validated invalidation, only until a later valid
successful refresh supersedes that failed attempt. A passing fixture report
does not prove HTTP caching, performance, server/client/proxy behavior,
authorization, confidentiality, notification delivery, or any production
cache. See `docs/labs/CACHE-CONTRACT-AUDITOR.md`.

## MCP Task Time Machine v1 (experimental)

The offline `mcp-audit lab task-time-machine` command group is separate from
connected MCP scans and does not change `AuditReport` schema version `1`. Its
strict contract identifiers are:

- `mcpaudit.task-time-machine.scenario.v1`;
- `mcpaudit.task-time-machine.result.v1`.

Authoritative strict JSON Schemas are emitted by `mcp-audit lab task-time-machine
schema scenario|result`. Unknown fields and implicit type coercion are rejected.
Scenario execution is seed-free and ordered by explicit `(at_ms, sequence)`
coordinates; sequence values must be unique. Duplicate event IDs remain valid
test input, but only the first event is applied and later copies are flagged.

Results use sorted compact canonical JSON with one terminal newline. They carry
the `2026-07-28` protocol profile, final SEP-2663 source revision, as-of date,
scenario digest, null seed, full transition explanations, bounded final task
state, coverage, assumptions, and stable findings `MCPTASK000` through
`MCPTASK008`. JSON-RPC error `data` accepts any bounded JSON value, including
scalars and arrays; arbitrary task result and error payloads are not reflected.

Verdicts are:

- `pass`: supported lifecycle invariants are not contradicted;
- `fail`: at least one supported protocol, design-inference, or local-fixture
  invariant is contradicted;
- `unknown`: only malformed, unsupported, or ambiguous semantics remain.

`task-time-machine run` emits human-readable output by default and canonical
JSON with `--json`. It exits `0` for `pass`, `1` for `fail` or `unknown`, and
`2` for invalid input selection or a filesystem boundary error. A task ending
in `failed` can still produce simulator verdict `pass`; the verdict grades the
scenario's lifecycle consistency, not task success.

The simulator covers task creation, polling cadence, local retry/backoff,
input-required round trips, cooperative cancellation races, expiry, completion,
JSON-RPC failure, duplicate delivery, stale or impossible future observations,
and terminal-state immutability. Retry policy and `work_started` are local
fixture semantics.
Initial `working` and terminal immutability are disclosed design choices where
SEP-2663 is not an exhaustive transition matrix. Expiry remains `UNKNOWN` unless
the scenario explicitly selects a local `mark_failed` or `delete` policy. Once
`delete` is applied, the task ID is unavailable and every later observation or
state-changing event is rejected.

The pure engine performs no file, environment, credential, wall-clock, or
network reads. The CLI reads only the exact regular non-symlink fixture path or
uses an in-memory built-in. A passing report proves only supported invariants in
the supplied synthetic scenario; it does not prove live MCP, SDK, host,
persistence, authorization, notification, adoption, interoperability, or
production behavior. See `docs/labs/MCP-TASK-TIME-MACHINE.md`.

## MCP Result Parcel Lab v1 (experimental)

The offline `mcp-audit lab result-parcel` group is separate from `AuditReport`
schema version `1`. Its strict contract identifiers are:

- scenario: `mcpaudit.result-parcel.scenario.v1`;
- report: `mcpaudit.result-parcel.report.v1`.

`mcp-audit lab result-parcel schema scenario|report` emits the authoritative
closed JSON Schemas. `analyze` accepts exactly one regular non-symlink JSON
file or one install-safe `--builtin`, renders human output by default, and
emits deterministic canonical JSON with `--format json`. It exits `0` for a
passing suitable or conditional recommendation, `1` for a failed or UNKNOWN
recommendation, and `2` for file-boundary or CLI misuse.

Stable `MCPPARCEL000` records malformed, unsupported, or bounded-out evidence.
`MCPPARCEL001`–`MCPPARCEL013` cover host capability, inline completeness and
size, reference expiry/availability, retrieval authority, content type and
integrity, chunk ordering/completeness/idempotency, progress/result
conflation, partial retrieval, retained cleanup, Tasks final results, and
redaction timing. Every finding names the scenario fields that explain it.
Confidential resource links require enforced principal binding even when the
scenario declares retrieval authorization unnecessary. Unknown task status,
unknown required-redaction stage, and absent observed content type remain
`UNKNOWN`; none can yield a complete suitable recommendation.

The lab profiles MCP `2026-07-28`: inline complete results and resource links
are core; `io.modelcontextprotocol/tasks` is a separately negotiated
extension; chunk streams and progress-as-delivery accept only provider/local
extension classifications. No result, transport, host, credential, remote
resource, or object store is inspected. See `docs/labs/RESULT-PARCEL-LAB.md`.

## SafeForge Manifest v0

SafeForge uses a separate, additive evidence-envelope contract; it does not
change `AuditReport` schema version `1`. The generated schema is checked in at
`examples/schemas/safeforge-manifest-v0.schema.json` and is tested against the
live `SafeForgeManifest` model.

The v0 contract is intentionally pre-install and read-only. Importing or calling
`mcp_audit.safeforge` does not install dependencies, launch an MCP server, run a
connected scan, evaluate a live policy, grade a server, or publish anything.
Producers populate the manifest; `validate_safeforge_manifest` checks its shape
and the research pipeline's fail-closed semantics.

`consume_forge_receipt` in `mcp_audit.safeforge_consumer` accepts a
`ForgeReceiptV0` payload plus its generated artifact root. It validates the
producer contract, rejects symlinks and any undeclared file, recomputes every
file and tree digest, verifies dependency and launch-config bindings, and then
runs only `scan_config_only`. A successful handoff records these stages, in
order: `source.bind`, `forge.plan`, `forge.generate`, `validate.static`,
`contract.preinstall`, and `audit.config`. Receipt, artifact, dependency, config,
or config-audit warnings block the handoff. The partial manifest remains
`building`; protocol negotiation, sandboxing, connected audit, grading, policy
binding, publication, and final receipt creation are explicitly outside this
consumer.

Before receipt ingestion, coordinators can pass mcpforge's exported JSON Schema
to `lint_forge_receipt_schema` in `mcp_audit.safeforge_contract_linter`. The
linter dereferences and canonicalizes both schemas, ignores annotation-only
changes such as titles and descriptions, and compares their accepted semantic
shape. Exact matches pass. New optional producer fields are classified as
`additive`, but still fail the strict v0 compatibility gate because MCPAudit
rejects unknown receipt fields. Removed fields, required-field changes, version
changes, and constraint changes are classified as `breaking`. The result includes
canonical producer and consumer SHA-256 digests, so a workflow can bind its
compatibility decision without importing or executing generated server code.

Contract schema input is limited to one MiB, receipt input to four MiB, and
schema normalization to local fragment references, 64 levels, and 10,000 nodes.
Malformed, external, missing, cyclic, or oversized schemas return structured
fail-closed output rather than escaping the JSON command contract.

ToolBOM entries bind declared capabilities to an implementation digest and
code-observed filesystem/network behavior. Filesystem access requires the
`filesystem` permission, and observed network destinations must match declared
egress. An unresolved producer security warning is not preinstall-eligible and
cannot be converted into a passed static stage.

The `mcp-audit safeforge preinstall` command composes those two boundaries. It
requires `--producer-schema`, `--receipt`, `--artifact-root`, `--run-id`,
`--created-at`, and `--coordinator-revision`. Contract linting runs before the
artifact path is inspected. Standard output is always one JSON object: exit `0`
means the contract and preinstall audit were accepted, exit `1` means a
fail-closed contract or preinstall decision, and exit `2` means the command
inputs could not be parsed. The command has no connected, install, sandbox,
grading, policy, publication, or finalization mode.

`mcp-audit safeforge run` resumes that accepted preinstall envelope through
`sandbox.prepare`, `sandbox.materialize`, `audit.connected`, `trust.grade`,
`runtime.policy.bind`, `publication.dry_run`, and `receipt.finalize`. Standard
output remains one strict JSON object. Exit `0` requires an `eligible` final
manifest; exit `1` is a fail-closed pipeline decision; exit `2` is invalid
input. The runtime command never edits an MCP client, installs on the host,
publishes, or contacts a generated-server endpoint outside its disposable
boundary.

The current research provider is macOS Seatbelt with network fully denied. It
proves isolated HOME/cache/temp state, denial of user-home and mounted-volume
access, keychain denial, locked offline materialization, CPU/memory/disk/process
and wall-time enforcement, process-group termination, and cleanup. Receipts
with credentials or any declared/observed egress are blocked because
redirect-safe hostname allowlisting is not yet proven. Runtime tool names,
descriptions, input/output schemas, annotations, prompts, resources, protocol,
receipt-bound launch configuration, and a bounded synthetic call are compared
before grading.
Generated tests and the connected MCP session run with process creation denied;
the session uses FastMCP's in-memory protocol transport, so the research grade
does not claim that an unrestricted host-side stdio launcher is safe.

Final policy evidence binds the exact artifact-tree and connected-audit
digests. The publication stage is a metadata-only local install-plan dry run.
The final receipt is created only when all thirteen stages are current and
passed; skipped, unknown, stale, failed, or blocked stages cannot finalize.

For deterministic receipt replay, the embedded config-only report replaces four
non-security runtime fields with canonical values: its timestamp is the required
coordinator `--created-at`, hostname is `<canonical-host>`, platform is
`canonical`, and elapsed time is `0.0`. Findings, warnings, coverage, server
configuration evidence, and risk calculations are not normalized. This makes
the report reference and partial manifest stable for identical declared inputs.

Stable v0 identities:

- `contract_id`: `safeforge.pipeline`
- `contract_version`: `0.1.0`
- `profile`: `research-mvp`

The validator distinguishes structural failures from semantic pipeline
failures. Structural failures use `SF-CONTRACT-SCHEMA`; semantic findings use
stable `SF-*` codes for tool identity, attempt history, state transitions,
stage order, final evidence, policy status, grade freshness, and publication
dry-run status. Required stages that are skipped, unknown, stale, failed, or
blocked cannot finalize as eligible.

Manifest models reject unknown fields and permit credential *key names* only.
Artifact references must use portable relative URIs and SHA-256 digests; local
absolute paths and `file:` URIs are invalid.

Finding targets:

- tool permission and drift findings use `tool_name` and additive
  `target_type: "tool"` / `target_name` metadata
- prompt/resource capability findings use `target_type` and `target_name`
- injection findings include `tool_name` for compatibility and additive
  `target_type` / `target_name` fields for tool, prompt, and resource targets
- SSRF findings use `target_type` and `target_name` for tool and resource targets
- trifecta findings use `severity`, `is_fleet`, `leg1_contributors`,
  `leg2_contributors`, `leg3_contributors` (lists of `[server_name, tool_name]`
  pairs), `rule_id`, `title`, and `remediation`; per-server findings live on
  `ServerAudit.trifecta_findings`, fleet findings on
  `AuditReport.fleet_trifecta_findings`
- shadowing findings use `kind` (exact|normalized|homoglyph), `severity`, `name`
  (canonical/colliding tool name), `collisions` (list of `[server_name, tool_name]`
  pairs ordered with the first-configured/presumed-legitimate server first),
  `description`, `rule_id`, `title`, and `remediation`; all findings live on
  `AuditReport.shadowing_findings` (fleet-level only — collisions are inherently
  cross-server); populated only with `--shadow-check`; does not affect
  `risk_score.composite`; policies may opt in with `fail_on.shadowing`

Compatibility rules:

- additive optional fields are allowed in compatible stable releases;
- existing stable fields require a release-note deprecation window before
  removal or rename in a breaking release;
- SARIF rule IDs must remain stable unless a breaking release explicitly
  documents a migration.

## Local checkup card

`mcp-audit checkup` (default file `checkup.html`), `check --card FILE` and legacy
`scan --card FILE` write a self-contained local HTML card. The fixed `.card`
element is 1200×630 pixels, following mockup C's paper, two-column grade and four
vitals layout. No remote resources, uploads, scripts, or automatic history are
used. A counts-only Markdown sticker line is printed on the terminal as well.

The card consumes the existing finding-class `ux_summary.grade` and caveat;
numeric risk scores and JSON schema version are unchanged. Config-only,
incomplete and legacy runs show **Preview**, with no letter. A letter is labeled
**deep scan**; both modes print “reach and hygiene, not a safety certificate.”
The date comes from the report's scan timestamp. The four vitals count instruction
signals (including experimental phrase hints), per-server plus fleet read/fetch/send
chain findings, tool-name collision findings, and auto-updating npm/PyPI package
launches recognized by the existing local package-reference parser. This last
count covers absent exact versions, npm tags/ranges, and PyPI wildcard pins;
it does not inspect arbitrary launch scripts or container updates. No package
registry is contacted. Incomplete/unrequested checks say “not checked” or show
an observed count marked “partial”; an unrun check never appears clean.

Default HTML and sticker contents exclude server names, hostnames, paths,
environment/header key names, tool names and evidence text. `--names` adds only
escaped, bounded, credential-redacted server names below the crop, through the
shared redact-then-slice helper. Review this explicit opt-in before sharing.
The HTML card is a presentation artifact, not a new JSON report schema.

`--previous FILE` reads only the explicitly selected local AuditReport JSON
(bounded to 16 MiB). A comparison is displayed only for an older report with the
same server identities and coverage, two letter grades, a non-worsening grade,
and fewer review actions. The text says “fewer review actions”, without claiming
verified fixes, elapsed repair time or improved runtime safety. Preview runs
never produce this comparison. Artifact destinations cannot alias input reports,
configuration files or other selected outputs.

## SARIF Report

All profiles include `runs[].properties.mcpAuditCoverage` and invocation
`toolExecutionNotifications` for partial, unrun, or unknown legacy coverage.
These notifications describe completion rather than security findings;
`executionSuccessful` does not imply complete coverage.
The default `compatibility` profile retains existing rule and result families,
and emits one warning-level `MCP-CH-CONFIG-PARSE-FAILURE` result for each
`review_source_skipped` warning. This includes discovered sources rejected for
symlinks (including symlinked ancestors), size above 1,048,576 bytes, nesting
depth above 64, more than 20,000 containers, or more than 1,000 servers, including
translated static `scan` runs. The result names the reason and the remedy
`--config FILE` to select the source explicitly (explicit inputs still have
size, nesting/container and server limits). It locates the source using the
matching config-health finding's `config_paths`, with the same URI conversion
and identifier redaction as other config-file results. Older reports without
source paths omit locations. The result and its rule keep
`properties.severity: "high"`, matching the JSON config-health finding; only
the SARIF `level` is `warning`. The rule is included in `tool.driver.rules` only
when present, with a fixed generic `fullDescription` that names no path. The existing `MCP-REVIEW-SOURCE-SKIPPED` invocation notification
and `executionSuccessful: true` remain; exit codes are unchanged. Runs without
source skips retain byte-identical compatibility output.
CLI `--sarif-profile extended` (Python `generate(report, profile="extended")`)
adds configuration-health results with stable IDs `MCP-CH-{FINDING-TYPE}`:
the existing `finding_type` is uppercased, and underscores become hyphens
(for example, `remote_endpoint` becomes `MCP-CH-REMOTE-ENDPOINT`). Findings
retain their severity and remediation. Applicable `config_paths` are emitted
as `locations[].physicalLocation.artifactLocation.uri`, including parse failures
with no parsed server. Results from old reports without source paths omit
locations rather than inventing them. Scores and existing JSON config-health
fields are unchanged.
The extended profile is unchanged: its existing high-severity config parse
failure is an error-level result, with no additional source-skip result.

SARIF output uses stable MCP rule IDs:

- `MCP001`-`MCP006`: permission categories
- `MCP007`-`MCP008`: prompt-injection findings
- `MCP009`: tool schema drift
- `MCP010`: policy gate violation
- `MCP011`-`MCP012`: SSRF findings
- `MCP013`: per-server lethal trifecta (HIGH)
- `MCP014`: fleet-level lethal trifecta advisory (MEDIUM)
- `MCP015`-`MCP017`: cross-server tool-name shadowing (exact / normalised / homoglyph)
- `MCP018`-`MCP019`: capability-escalation ("rug pull") vs pin baseline (capability gain / description-injection gain)
- `MCP020`-`MCP023`: launch-config / provenance drift vs pin baseline (command / args / url / credential key-names)
- `MCP024`: launch-artifact integrity drift vs pin baseline (on-disk binary/script hash change)
- `MCP025`: registry package-verification drift vs pin baseline (npm/PyPI published hash change; network, opt-in)
- `MCP026`: byte-level artifact verification vs pin baseline (downloaded bytes don't match the registry-published hash, or a pinned file changed/added since baseline; network, opt-in)
- `MCP027`: pin integrity verification failed (untrusted signer, invalid signature,
  or modified baseline; HIGH, skips saved-baseline comparisons)
- `MCP040`: outbound destination outside the egress allowlist (fixed, non-caller-controlled destination; opt-in `--egress-check`)
- `MCP041`: unbounded caller-controlled outbound destination (URL/host parameter or templated host authority; opt-in `--egress-check`)
- `MCP042`: allowlisted destination with residual egress risk (multi-tenant data-bearing API or caller-attachable credentials; opt-in `--egress-check`)
- `MCP043`: explicit served annotation contradicts MEDIUM-or-better keyword capability evidence (HIGH for destructive evidence, MEDIUM otherwise)
- `MCP055`: a served `readOnlyHint=true` contradicted by writes observed in a sandboxed canary call and its immediate repeat (HIGH; opt-in `--canary-observe`, macOS stdio only)

## Compatibility Fixture

The report fixtures in `tests/fixtures/reports/` cover representative connected,
failed, config-only, policy-failed, prompt/resource-heavy, SSRF, and trifecta reports. Tests
validate that fixtures still load through the current Pydantic models, generate
SARIF with the expected stable rules, and match the golden output-contract
snapshot in `tests/fixtures/reports/output_contract_snapshot.json`.

Upgrade compatibility fixtures in `tests/fixtures/reports/legacy/` cover older
report shapes that predate additive prompt/resource and config-health fields.
They also verify that future additive fields are ignored by the current model,
matching the stable compatibility rule for tolerant downstream consumers.

Redacted field-report fixtures in `tests/fixtures/reports/field/` cover mixed,
single-client, and quiet config-only setup shapes from real-world review paths.
The Python parser, Node parser, and dashboard summary examples are contract
tested against compatibility and field-report fixtures so output-consumer
friction can be turned into small regressions before the beta label.

## Seen servers and the server list

Both keys are left out when there is nothing to say, and neither changes a finding,
warning, grade or estimate. See [Sources](SOURCES.md).

`source_inventory` is a list with one entry per exact server name:

- `name`, and `sources`: each `{kind, location, profile, enabled, host_managed, count}`.
- `configured`: a settings file or `claude mcp list` has the name, not switched off.
- `running`: a process has the name.
- `may_be`: `{name, switched_off}` for each configured entry that starts a program of this name.
- `note`: a fixed word for a running name, or `null`. `no_source`: every source
  this run was asked to read was read, and none has it. `sources_incomplete`: no source
  that was read has it, but some were not read, or were left out with `--client` or
  `--config`. `switched_off`: only switched-off entries have it.

`seen_servers` is present only when `--running` or `--from-claude-cli` was used. It holds
counts and problems, never a name or a command line:

- `from_claude_cli`: `claude mcp list` was started, so servers may have been too.
- `running`: `ps` was asked for.
- `named_servers`: how many named servers were listed.
- `unnamed_processes`: processes that mention MCP and could not be identified.
- `folded_processes`: processes under a listed launcher that have another name.
- `errors`: fixed sentences about a failure, a limit or lines that were not understood.

## CI Examples

Write SARIF for GitHub code scanning:

```yaml
- name: Audit MCP servers
  run: mcp-audit check --include-discovered --sarif mcp-audit.sarif
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: mcp-audit.sarif
    category: mcp-audit
```

Use JSON plus a local policy gate:

```bash
mcp-audit check --include-discovered --output-json mcp-audit.json --policy examples/policies/balanced-team-ci.yaml
```

Exit code `2` after this command means reports were written but the policy gate
failed. A legacy `scan` form refused by the interceptor also exits `2`, but
before anything is scanned or written; see [Exit Codes](#exit-codes).

Copy-paste workflow examples live in `examples/ci/`:

- `github-code-scanning.yml`
- `generic-json-policy.yml`
- `forge-then-audit.yml`
