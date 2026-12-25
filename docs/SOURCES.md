# Sources: every server on this machine, once

`mcp-audit inspect` and `mcp-audit check --include-discovered` read these sources:

| Source | Where it reads | Flag |
|---|---|---|
| Claude Code, Claude Desktop, Cursor, VS Code, Windsurf | their usual config files | default with `--include-discovered` |
| Codex | `~/.codex/config.toml` and `~/.codex/*.config.toml` profile files | default with `--include-discovered` |
| Claude Desktop extensions | `Claude Extensions/*/manifest.json`, switch in `Claude Extensions Settings/<id>.json` | default with `--include-discovered` |
| Claude Code's own list | `claude mcp list` (adds plugin and remote servers no file holds) | `--from-claude-cli` |
| Running processes | the `ps` process table | `--running` |

The last two run a program, so they are opt-in. `--from-claude-cli` runs the command
in a fresh empty folder. Claude Code then does not start user, plugin or managed stdio
servers while listing them, but it may still check remote servers.

## What each source can do

- A profile server (Codex `*.config.toml`) is marked "not always on". Its identity ends with `@profile`.
- An extension switched off in its settings, or a Codex server with `enabled = false`, is marked disabled and is never started.
- A running or listed server is a **sighting**. It is listed and nothing more. A sighting has no command, no arguments and no URL field, it is never passed to the scanner, and `check --connect-all` connects to exactly the servers it connected to before.
- A server found running that no settings file names is reported as running, not configured.

## Connecting

`check --connect-all` connects to the original five clients only. Codex and extension
servers need `--connect-sources`. `--connect --server CLIENT:SCOPE:NAME` is an explicit choice
for one server. `scan`, `watch` and the MCP server do not read the new sources.

## One server, once

The same server often appears in several places. `inspect` and `check` print a
"Servers by source" list with one line per server and every source that names it.
Two sightings are one server when they share a launch key (package, module, script or URL
host and path) or a name. `a-b` and `a_b` are one name; a running `github-mcp-server`
matches a configured `github`.

## Secrets

Command lines can hold secrets. Arguments, `NAME=value` assignments and URL passwords or
queries are redacted before a sighting exists. Environment and header values are never
read into a report, only their key names. Errors from the two programs print fixed text,
never their output.

## Report fields (additive)

Reports from before this change load unchanged, and a report without sources has the same bytes.

- `source_inventory` (on the report; left out when empty): a list of `{name, aliases, sources, configured, running}`. Each source is `{kind, location, profile, enabled, host_managed}`; `kind` is a client value, `claude_cli` or `process`.
- `ServerConfig.profile` and `ServerConfig.enabled` (left out when unset).
- `ClientType` gains `codex` and `claude_extension`.
- `inspect --json` gains `merged`, and `sightings` and `sighting_errors` when a sighting flag is used. Each server gains `always_on`, `profile` and `enabled`.
- A `running_not_configured` warning for each running server no source names.

## Moving from shadow-mcp

| shadow-mcp | MCPAudit |
|---|---|
| `shadow-mcp discover` | `mcp-audit inspect --include-discovered --from-claude-cli --running` |
| `shadow-mcp scan` | `mcp-audit check --include-discovered --from-claude-cli --running` |
| `shadow-mcp scan --connect`, `deep-scan` | `mcp-audit check --include-discovered --connect-all --connect-sources`, or `--connect --server ID` for one |
| `shadow-mcp sources` | `mcp-audit inspect --include-discovered --details` |
| `--no-processes`, `--no-cli` | leave out `--running`, `--from-claude-cli` |
| `--json PATH` | `--output-json PATH` |
| `--home PATH` | set `HOME` for the run |
| `mcp-serve` | `mcp-audit serve` |
| `grade-missing` | no equivalent; MCPAudit grades by capability, not by an mcp-trust registry |
