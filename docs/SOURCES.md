# Sources: where servers are found

`mcp-audit inspect`, `check` and `checkup` read these by default, with or without
`--include-discovered`. `--config FILE` alone limits them to that file, and `--client`
limits them to the clients you name.

| Source | Where it reads |
|---|---|
| Claude Code, Claude Desktop, Cursor, VS Code, Windsurf | their usual config files |
| Codex | `config.toml` and the `*.config.toml` profile files in `CODEX_HOME`, or in `~/.codex` when it is not set |
| Claude Desktop extensions | `Claude Extensions/*/manifest.json`, switch in `Claude Extensions Settings/<id>.json` |

`scan`, `watch`, `discover` and the MCP server read the first row only.

## Codex

- A profile file applies only when Codex starts with that profile. Its entries are read over the main file, as Codex does it, are marked "not always on" and have an identity that ends in `@PROFILE`. Only servers that the profile file names are listed for it.
- Not read: `.codex/config.toml` in the project folder and above it up to the Git root, and `config.toml`, `requirements.toml` and `managed_config.toml` in `/etc/codex` (on Windows, `managed_config.toml` in the Codex folder). Codex can use them, so they can add, change or switch off servers. If one is there, no Codex server is started, `check` warns with `codex_config_not_read`, `config_health` is partial, and `inspect` lists the file as "not read". A file in a folder that cannot be opened counts as there. If a Codex file sets `project_root_markers`, the project files are not known, so no Codex server is started either, and the warning names that file. Settings from the command line, the cloud or device management are not seen at all.
- Limits: 64 profile files, 1 MiB for each file, 1000 servers in all. Linked files are refused. What goes over a limit is reported.
- Fields that hold the name of an environment variable show a name only when it has the form `A_NAME_1`, and has an underscore if it is 20 characters or longer. Anything else is shown as `(name withheld)`, because it could be a pasted secret. A short secret of capital letters and digits, or one with underscores, can still pass as a name. That is no finding: `http_proxy` is a valid name and is withheld too.

## Claude Desktop extensions

- `platform_overrides` for this platform are applied: `command` and `args` replace the base values, `env` is merged.
- Limit: 500 extensions. A linked folder, a folder without `manifest.json` and a wrongly typed `server` or `mcp_config` are reported and not read.
- An extension is reviewed from its files and never started, with any option: only Claude Desktop can apply its folder, its `${...}` placeholders and its saved settings.
- `pin --stale` and `--clear-stale` stop while one extension manifest cannot be read, a manifest without `server.mcp_config` included, even if its name is readable. They name the file; repair or remove that extension to go on.

## Connections

- `check --connect-all` connects to Codex servers only with `--connect-sources`. `--connect --server CLIENT:SCOPE:NAME[@PROFILE]` is an explicit choice for one server.
- A Codex server that is switched off is never started. The switch of an extension is shown. A switch that cannot be read counts as off. If the main file cannot be read, the servers of every profile count as off. Off switches of the other clients are not read.
- A profile that switches a server off applies only to that profile's own entry (`NAME@PROFILE`). The entry of the same name from the main file is still started.
- A Codex server that sets `cwd` is never started, because MCPAudit does not apply the folder and a relative command could then start another program.

## Pins

`pin` connects to the servers of the first row only. `pin --stale` and `--clear-stale` also count the names
that Codex lists, so a pin is not called stale because only Codex still has the server. If a Codex file
cannot be read in full, or a file that Codex can use is not read here (see above), both stop with
exit code 1 and change no pin, as they do for an unread client config. In a repository with a
`.codex/config.toml`, run `pin` from another folder. If a Codex file sets `project_root_markers`, another folder
does not help: remove that setting. A `config.toml` that is a link is not read, so
while it is one, both stop too.
