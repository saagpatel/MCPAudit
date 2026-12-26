# Sources: where servers are found

`mcp-audit inspect`, `check` and `checkup` read these by default, with or without
`--include-discovered`. `--config FILE` alone limits them to that file, and `--client`
limits them to the clients you name.

| Source | Where it reads |
|---|---|
| Claude Code, Claude Desktop, Cursor, VS Code, Windsurf | their usual config files |
| Codex | `config.toml` and the `*.config.toml` profile files in `CODEX_HOME`, or in `~/.codex` when it is not set |

`scan`, `watch`, `discover` and the MCP server read the first row only, and `discover` and `watch` refuse
`--client codex`. A server from the second row is listed and reviewed. It is never started: `check
--connect-all` skips it with a `source_not_connected` warning, and `check --connect --server` refuses it.

## Codex

- A profile file applies only when Codex starts with that profile. Its entries are read over the main file, as Codex does it, are marked "not always on" and have an identity that ends in `@PROFILE`. Only servers that the profile file names are listed for it.
- A switch `enabled = false` is shown as "disabled". A switch that cannot be read counts as off, and if the main file cannot be read, the servers of every profile count as off.
- Only these files are read. Codex can also use project files (`.codex/config.toml`) and files in `/etc/codex`, which are not read here and not named yet. Settings from the command line, the cloud or device management are not seen at all. What Codex really runs can differ from what is listed.
- Limits: 64 profile files, 1 MiB for each file, 1000 servers in all. Linked files are refused. What goes over a limit is reported.
- Only names, commands and key names are kept, never values of `env` or headers.

## Pins

`pin` connects to the servers of the first row only. `pin --stale` and `--clear-stale` also count the names
that Codex lists, so a pin is not called stale because only Codex still has the server. If a Codex file
cannot be read in full, both stop with exit code 1 and change no pin, as they do for an unread client config.
Project and system files of Codex are not read, so a name that only they list can still look stale.
A `config.toml` that is a link is not read (see Limits above), so while it is one, both stop.
