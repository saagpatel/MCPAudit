# Sources: where servers are found

`mcp-audit inspect`, `check` and `checkup` read these by default, with or without
`--include-discovered`. `--config FILE` alone limits them to that file, and `--client`
limits them to the clients you name.

| Source | Where it reads |
|---|---|
| Claude Code, Claude Desktop, Cursor, VS Code, Windsurf | their usual config files |
| Codex | `config.toml` and the `*.config.toml` profile files in `CODEX_HOME`, or in `~/.codex` when it is not set |
| Claude Desktop extensions | `Claude Extensions/*/manifest.json`, switch in `Claude Extensions Settings/<id>.json` |

Two more sources are read only when you ask for them: `--from-claude-cli` runs `claude mcp list`,
which adds plugin and remote servers that no file holds, and `--running` runs `ps`.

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

## Seen servers

What `--from-claude-cli` and `--running` find is only listed and never passed to the scanner. A
server that is also in a config file still follows the rules above.

- **`claude mcp list` may start and contact servers of Claude Code.** MCPAudit runs it in an empty folder so that a project's own `.mcp.json` is not part of it. That is no protection against the servers it does start. When it ends, and at the latest after 30 seconds or 8 MiB of output, what it started in its own process group is stopped too, also after a normal end. A program that made a group of its own is not reached. What was printed until then is used, and the report says when it was stopped early.
- `--running` can only find processes whose command line mentions MCP. A server that does not is missed.
- A process is named only by the package after `npx`, `uvx` or `npm exec`, the module after `python -m`, a script, or the program itself, and only when that name mentions MCP. The nearest telling folder of a script counts too if it mentions MCP itself. `ps` does not show where a path with a space ends, so a folder name that mentions MCP and has a space after it can show as the program. No other folder name and no other part of a command line is shown.
- `host_managed` is `true` when a known client started the process, else `null`. Other processes that mention MCP, such as `docker run`, are one count. Many may not be servers. Known clients, such as the Claude and Codex programs, are left out of it.
- A process that a listed launcher started (`npx`, `uvx`, `uv run`, a shell and the like) is part of that launcher's entry. If it has another name, it is counted in `folded_processes`. A server that any other program started, such as an MCP gateway or a client below one, is listed on its own. MCPAudit's own process, and the launchers right above it that run `mcp-audit`, are left out.
- `ps` lists the processes of all users, so the name of another user's server can show. A secret that itself contains "mcp" and stands where a name is expected would show too.
- In `claude mcp list`, a line without a known status, and everything up to the next status, is counted and not named, because an argument can hold a line break. An argument with a copied status in it, such as `- ✓`, is enough to get past this, so a name in this list can be forged by whoever wrote the arguments.
- At most 500 named servers are listed for each program. What goes over that is reported as a count.

`seen_servers` in the report JSON holds counts and problems, not names: how many named servers were
seen, the unnamed and folded processes, and errors. HTML and the terminal show the same. The
names are in the list below. Nothing of it is a finding
or changes a grade. SARIF does not hold it.

`pin` does not know names that only `--running` or `--from-claude-cli` saw: `pin --stale` and `--clear-stale` look at configured
sources only, so a pin of a server that runs but is in no config file still counts as stale.
`check --connect` reviews one server, so it cannot be combined with these two flags.

## Servers by source

`inspect` and `check` print one line per server name, with every source that has that name. With
`--config FILE` alone there is one source, so the list is left out.

- Names are compared exactly. `a-b` and `a_b` are two lines.
- **The same name can mean two servers.** The line shows every source, so check the files when it matters.
- A running process is named after its package or program, so it often differs from the name in a file. If a configured entry starts a program of that name, the line says "may be `NAME`", and adds "which is switched off" when that entry is. The two lines stay separate, because another copy of the same program looks the same.
- Otherwise a running process whose name no source has is marked. If every source this run was asked to read was read, the mark is "no source has this name". If some were not read, or were left out, it is "in no source that was read", and one line says that some sources were not read. That is so with `--client`, with `--config` without `--include-discovered`, when a config file was skipped or could not be read, when `~/.claude.json` holds other project scopes (empty ones too), and when `claude mcp list` was asked for and failed or was cut.
- If only switched-off entries have the name, the mark is "switched off in every read source that has this name".
- With `--connect --server ID` the list holds the selected server only.

The report JSON and the terminal hold this list. HTML and SARIF do not. It gives no warning and
no finding, and changes no grade.

## Report fields

Reports from before this change load unchanged. A report of `--config FILE` alone has none of the new fields. A report that reads the default sources has `source_inventory` whenever it lists a server.

- `source_inventory` (left out when empty): a list of `{name, sources, configured, running, may_be, note}`. Each source is `{kind, location, profile, enabled, host_managed, count}`; `kind` is a client value, `claude_cli` or `process`. Each `may_be` item is `{name, switched_off}`. `note` is `no_source`, `sources_incomplete`, `switched_off` or `null`.
- `seen_servers` (left out unless a flag was used): `{from_claude_cli, running, named_servers, unnamed_processes, folded_processes, errors}`.
- `ServerConfig.profile`, `ServerConfig.enabled` and `ServerConfig.launch_blocker` (left out when unset).
- `ClientType` gains `codex` and `claude_extension`.
- `inspect --json` gains `merged`, and `sightings`, `unnamed_processes`, `folded_processes` and `sighting_errors` when one of the two flags is used. Each server gains `always_on`, `profile` and `enabled`.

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
