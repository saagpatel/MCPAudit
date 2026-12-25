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
- Lines that were not understood, and servers over the limit of 500 for each program, are reported as a count.
