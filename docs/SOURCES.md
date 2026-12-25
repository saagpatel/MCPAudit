# Sources: where servers are found

`mcp-audit inspect`, `check` and `checkup` read the first three rows by default, with or
without `--include-discovered`. `--config FILE` alone limits them to that file, and `--client`
limits them to the clients you name.

| Source | Where it reads | When |
|---|---|---|
| Claude Code, Claude Desktop, Cursor, VS Code, Windsurf | their usual config files | default |
| Codex | `~/.codex/config.toml` and `~/.codex/*.config.toml` profile files (`CODEX_HOME` is not followed) | default |
| Claude Desktop extensions | `Claude Extensions/*/manifest.json`, switch in `Claude Extensions Settings/<id>.json` | default |
| Claude Code's own list | `claude mcp list` (adds plugin and remote servers no file holds) | `--from-claude-cli` |
| Running processes | the `ps` process table | `--running` |

`scan`, `watch`, `discover` and the MCP server read the first row only.

## Switches and connections

- A profile server (Codex `*.config.toml`) is marked "not always on". Its identity ends with `@profile`.
- A Codex or extension server that its source switches off is marked disabled and is never started. A switch that is there but cannot be read counts as off and is reported. Off switches of the other clients are not read.
- `check --connect-all` connects to Codex and extension servers only with `--connect-sources`. `--connect --server CLIENT:SCOPE:NAME` is an explicit choice for one server.
- An extension whose launch holds a `${...}` placeholder is never connected to, because only Claude Desktop can fill it in.

## Seen servers

`--from-claude-cli` and `--running` each run a program, so they are opt-in. What they find is
only listed and never passed to the scanner. A server that is also in a config file still
follows the rules above.

- **`claude mcp list` may start and contact servers of Claude Code.** MCPAudit runs it in an empty folder so that a project's own `.mcp.json` is not part of it. That is no protection against the servers it does start.
- `--running` can only find processes whose command line mentions MCP. A server that does not is missed.
- A seen server has a name, its source, a transport where Claude Code shows one, and for a process whether a known client started it. Nothing else of a command line is kept, because it can hold a secret in any shape.
- A name is taken only from a known position: the package after `npx`, `uvx` or `npm exec`, the module after `python -m`, a script path, or the program itself. Every other process that mentions MCP, such as `docker run`, is listed as `(unnamed)`. That can include programs that are not servers.
- Each process counts, so one server started through `npx` can show as several. Only MCPAudit's own process and the `uvx`, `uv run` or shell line that runs `mcp-audit` by name above it are left out.
- An argument in the output of `claude mcp list` can hold a line break. A line without a known status, and everything up to the next status, is counted and not named, so that its text does not show as a server. An argument that copies a whole status line could still get past this.
- Lines that were not understood, and servers over the limit of 500 for each program, are reported as a count. A program that fails is reported too. In `check` these are report warnings (`seen_servers_incomplete`).
- `check --connect` reviews one server, so it cannot be combined with these two flags.

## Servers by source

`inspect` and `check` print one line per server name, with every source that has that name. With
`--config FILE` alone there is one source, so the list is left out.

- Names are compared exactly. `a-b` and `a_b` are two lines, and so are `github` and a running `github-mcp-server`.
- **The same name can mean two servers.** The line shows every source, so check the files when it matters.
- A running process whose name no source of this run has is reported as `running_not_configured`. It may still be configured under another name, or in a file this run did not read. Unrecognized processes are reported the same way, as one count. So is a running process whose name only switched-off entries have.
- With `--connect --server ID` the list holds the selected server only.

The report JSON and the terminal hold this list. HTML holds the warnings only. SARIF holds neither the
list nor these warnings.

## Report fields

Reports from before this change load unchanged, and a report without sources has the same bytes.

- `source_inventory` (on the report; left out when empty): a list of `{name, sources, configured, running}`. Each source is `{kind, location, profile, enabled, host_managed, count}`; `kind` is a client value, `claude_cli` or `process`.
- `ServerConfig.profile` and `ServerConfig.enabled` (left out when unset).
- `ClientType` gains `codex` and `claude_extension`.
- `inspect --json` gains `merged`, and `sightings` and `sighting_errors` when a flag for seen servers is used. Each server gains `always_on`, `profile` and `enabled`.

## Moving from shadow-mcp

| shadow-mcp | MCPAudit |
|---|---|
| `shadow-mcp discover` | `mcp-audit inspect --from-claude-cli --running` |
| `shadow-mcp scan` | `mcp-audit check --from-claude-cli --running` |
| `shadow-mcp scan --connect`, `deep-scan` | `mcp-audit check --connect-all --connect-sources`, or `--connect --server ID` for one |
| `shadow-mcp sources` | `mcp-audit inspect --details` |
| `--no-processes`, `--no-cli` | leave out `--running`, `--from-claude-cli` |
| `--json PATH` | `--output-json PATH` |
| `--home PATH` | set `HOME` for the run |
| `mcp-serve` | `mcp-audit serve` |
| `grade-missing` | no equivalent; MCPAudit grades by capability, not by an mcp-trust registry |
