# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [4.2.2] - 2027-01-02

MCPAudit 4.2.2 is 4.2.1 plus security fixes. Report fields and `schema_version` do not change.
What to do if this happened to you is in the [release notes](docs/4.2.2-RELEASE-NOTES.md).

### Security

- `pin --pin-file` and the `lab` commands with `--force` no longer replace a settings file of an MCP
  client. Before, `mcp-audit pin --pin-file ~/.claude.json` ended with exit code 0 and had rewritten
  Claude Code's settings as a pin file, and `lab agent-ui scan FILE --json ~/.claude.json --force` put
  a report in their place. Both now end with exit code 2 and leave the file as it is.
- `pin` no longer writes through a link that lies beside the pin file under the name of one of its
  helper files, and no longer takes a link to a file that holds something other than pins. In a folder
  that somebody else prepared, such links could lead to any file of yours.
- `checkup` no longer writes its usual card, `checkup.html`, through a link of that name.
- The GitHub Action no longer writes its `sarif` and `json` reports through a link, nor through a
  linked folder in a relative path, and uploads none. It stops with exit code 2 before the scan. A
  pull request could bring such a link. Of a full path, only the file itself is checked. With
  `working-directory`, the upload now takes the report of the run, not a file of the same name in
  the top folder.
- Not covered: a report file that you name yourself in `check`, `checkup`, `inspect` or `watch`. If it is
  a link, the report is still written to where the link leads, unless that is a settings file.
  A linked folder in the path of such a report is followed in the same way.
- Not covered either: A `working-directory` of the Action that is a link, or lies in a linked folder, is
  still followed.
- Not covered: a linked folder in the path that you give as `--pin-file`. `pin` follows it, unless it
  leads to a settings file.
- Not covered, as in 4.2.1: Claude Desktop's `config.json` and `developer_settings.json` on Windows,
  and a settings link inside an extensions folder or a Codex or VS Code profile whose target has
  another name. Nor are settings that a client keeps under a name and in a place that are not on the
  list under 4.2.1.

### Changed

- `pin` takes no settings file of a client as its pin file, whatever it is asked to do, `--status`
  included. It refuses the places that clients are known to use, and names like theirs (the list is
  under 4.2.1). Pins that you already keep under such a name, for example `.claude/pins.json`, keep
  working: a file that holds only pins is recognized. In a `.claude`, `.codex`, `.cursor` or `.vscode`
  folder, names that end in `.yaml` or `.yml` are always free for pins.
- Pins that lie at the very place of a client's settings, such as `.vscode/mcp.json` or
  `.claude/settings.json` of the project you are in, are refused now. So is a damaged pin file with a
  name like that of settings. Move the file to another name yourself and give that to `--pin-file`.
- `pin` refuses a pin file that is the file given as `--config`.
- `pin` refuses a link to an empty or damaged pin file. Give the real path of that file instead.
- `pin` stops with exit code 1 if the lock file beside the pin file is a link or can't be opened.
- The `lab` commands refuse an output that is one file under several names (hard links).

### Fixed

- The demo commands in `docs/MCP-TRUST-PACKET.md` run the current `fastmcp-builder` and `mcp-audits`
  releases instead of old pinned ones, and the example workflow `examples/ci/forge-then-audit.yml`
  builds its server with `fastmcp-builder` 0.5.0.

### Release boundary details

Release status: approved
Publication decision: GO

Release metadata for all three distributions, the Registry descriptor, Action
examples, pre-commit example, and `docs/release-state.json` identify 4.2.2.
Until publication completes, those source references are proposed release
identities rather than proof that any public artifact or Registry entry exists.
To go back to 4.2.1, install `mcp-audits==4.2.1`, or `mcp-audits[labs]==4.2.1` if
labs is in the same environment. That also brings back the faults fixed here.

## [4.2.1] - 2027-01-01

MCPAudit 4.2.1 is 4.2.0 plus security fixes. Report fields and `schema_version` do not change.
A coverage state or an exit code can: read the [release notes](docs/4.2.1-RELEASE-NOTES.md).

### Fixed

- A report no longer replaces a settings file of an MCP client that the run did not read. Before,
  `mcp-audit check --config a.json --output-json ~/.claude.json` ended with exit code 0 and had
  written the report over Claude Code's settings. `check`, `inspect`, `watch` and `skills scan`
  now write nothing if the output is a settings file in a place a client is known to use, or
  exists and is named like one: `.claude.json`, `.mcp.json`, `mcp.json`, `mcp_config.json`,
  `claude_desktop_config.json`, `settings.json`, `settings.local.json`, `managed-settings.json`,
  `managed-mcp.json`, any `.toml` or `.code-workspace`, a file directly in a `.claude`, `.codex`,
  `.cursor` or `.vscode` folder, or anything below `Claude Extensions` or
  `Claude Extensions Settings`. A link is followed to its end. An existing output that is a hard
  link is refused wherever the command writes into the file itself, because its other names would
  change with it. If you keep a report under such a name, choose another. A new file is never
  refused, except by `watch`, which writes its outputs again and again.
- Not covered by this: Claude Desktop's `config.json` and `developer_settings.json` on Windows,
  and a settings link inside an extensions folder or a Codex or VS Code profile whose target has
  another name.
- Artifact checks say `partial`, never `complete`, for a start command that was not read fully,
  and `checkup` does not then call its launches checked.
- `uvx -wPKG==1` is read like `uvx --with PKG==1`.

### Security

- If an option was written with an empty `=` (`--api-key=`) and its value followed as the next
  word, MCPAudit named that word as the package source, and `pin` with `--verify-artifacts` or
  `--download-artifacts` could ask a package registry for it.
- `discover` showed secrets that stood in the start command of a server.
- Long GitHub app tokens, age secret keys and Google API keys are now recognized by their shape.
- Still shown, as before: the word after a secret option written with an empty `=` (in the
  arguments that `discover --verbose` lists, in scan reports and in saved pins), a token given as
  a query item without a name (`?<token>`), a key in the path of an address, and in the `args`
  field the value of an option this version can't read.

### Release boundary details

Release status: approved
Publication decision: GO

Release metadata for all three distributions, the Registry descriptor, Action
examples, pre-commit example, and `docs/release-state.json` identify 4.2.1.
Until publication completes, those source references are proposed release
identities rather than proof that any public artifact or Registry entry exists.
To go back to 4.2.0, install `mcp-audits==4.2.0`, or `mcp-audits[labs]==4.2.0` if
labs is in the same environment. That also brings back the faults fixed here.

## [4.2.0] - 2026-12-25

MCPAudit 4.2.0 finds more servers: those of Codex and of Claude Desktop extensions and, when asked,
those that Claude Code lists or that are running. Reports gain fields; `schema_version` does not change.

### Upgrade notes

- **Policy results can change on upgrade.** If Codex or Claude Desktop extensions are installed
  and you change nothing, `inspect`, `check` and `checkup` now also list their servers,
  switched-off ones and profile entries included. They count for every rule that looks at each
  server: `allow_servers`, `require.pins`, `max_risk`, `deny.permissions` and every `fail_on`
  rule, `fail_on.config_health`, `fail_on.coverage` and the fleet rules `fail_on.trifecta` and
  `fail_on.shadowing` among them. So scores, findings and exit codes can change, and a policy with
  `allow_servers` can newly fail. Nothing of Codex or of an extension is started by default.
  `pin --stale` and `--clear-stale` can newly stop with exit code 1 if a Codex or extension source
  cannot be read, or if the project you are in has a `.codex/config.toml`, which MCPAudit does not
  read; run `pin` from another folder then.
- **The way back.** To keep the earlier set, name the clients:

  ```bash
  mcp-audit check --client claude_code --client claude_desktop --client cursor \
    --client vscode --client windsurf
  ```

  In the Action, that is `clients: claude_code,claude_desktop,cursor,vscode,windsurf`. `pin` has
  no such option. To go back completely, install 4.1.1 as described below.

### Added

- `inspect`, `check` and `checkup` now read Codex servers unless `--config` names one file: from
  `config.toml` and its `*.config.toml` profile files in `CODEX_HOME` or `~/.codex`. A profile is
  read over the main file, as Codex does it; its servers are marked as not always on and named
  `...@PROFILE`. A server that is switched off is never started; a switch or main file that cannot
  be read counts as off. A server that sets `cwd` is never started either. `--connect-all`
  connects to Codex servers only with the new `--connect-sources`; `--connect --server ID` can
  start one enabled server by name. Files, folders and entries that are left out are reported. A
  project's `.codex/config.toml` and the files in `/etc/codex` are not read; if one is there, even
  in a folder that cannot be opened, it is named and no Codex server is started, and the same
  holds when a Codex file sets `project_root_markers`. `scan`, `watch`, `discover` and the MCP
  server do not read Codex, and `discover` and `watch` refuse `--client codex`. `inspect --json`
  servers gain `always_on`, `profile` and `enabled`. A name field such as `bearer_token_env_var`
  shows a name only when it looks like a variable name. `--redact` hides profile names. See
  `docs/SOURCES.md`.
- `inspect`, `check` and `checkup` also read Claude Desktop extensions from
  `Claude Extensions/*/manifest.json`, with `platform_overrides` for this platform and the on/off
  switch from `Claude Extensions Settings/<id>.json`. They count for policy like Codex servers.
  MCPAudit never starts one, because only Claude Desktop can apply an extension's folder,
  placeholders and saved settings. `discover` and `watch` refuse `--client claude_extension`.
- `inspect`, `check` and `checkup` take `--from-claude-cli` (runs `claude mcp list`) and
  `--running` (runs `ps`). Both are off unless given. `claude mcp list` may start and contact
  servers of Claude Code, and the report says so when it ran. Named servers are listed as "seen"
  with their source. A name is only ever the package, module, script or program name at a known
  position; a folder name counts only when it mentions MCP itself. Other processes that mention
  MCP are one count. Failures, limits and lines that were not understood are reported in
  `seen_servers`, a new report field that is left out unless a flag was used, and change no grade.
  Seen servers are never passed to the scanner; `run_scan` refuses anything that is not a
  `ServerConfig`.
- `inspect`, `check` and `checkup` print "Servers by source": one line per server name with every
  source that has it. Names are compared exactly, so one name can stand for two servers, and one
  server under two names gets two lines. A running process says which configured entry it may be
  when that entry starts a program of the same name. Otherwise it says "no source has this name",
  or "in no source that was read" when some sources were not read (`note`: `no_source`,
  `sources_incomplete` or `switched_off`). None of it is a warning or finding. Reports gain
  `source_inventory`, left out when empty. `--connect` cannot be combined with `--from-claude-cli`
  or `--running`. `docs/SOURCES.md` also maps shadow-mcp commands.
- `check --redact` now also replaces server names that start or end with a sign, such as
  `@scope/package`, and no longer fails when a server is named like a word of the report, such as
  `cursor` or `network`.
- `pin --stale` and `pin --clear-stale` also count the server names that Codex and extensions
  list. They stop, and change no pin, when a Codex file cannot be read in full or a file that
  Codex can use is not read here.

### Changed

- `check --connect --server ID` is now blocked only by a diagnostic for that server or for a whole
  file of its own client. Another client's broken file no longer blocks it.
- The serve tools `check_server`, `list_discovered_servers`, `get_high_risk_servers` and
  `get_*_findings` warn about config files and entries that were rejected (`config_not_audited`).
  A rejected entry is named; repeated keys are only counted. `check_server` and
  `check --connect --server ID` no longer fail because of a rejected entry of another server; a
  diagnostic for that server or for a whole file still stops them.

### Fixed

- `uvx --lfs PACKAGE` keeps its package name and registry lookup: `--lfs` is a switch and takes no
  value.
- `check --redact` no longer fails, and no longer changes `client`, `transport` or `scope`, when a
  server is named like one of those words, such as `claude_code` or `stdio`.

### Release boundary details

Release status: approved
Publication decision: GO

Release metadata for all three distributions, the Registry descriptor, Action
examples, pre-commit example, and `docs/release-state.json` identify 4.2.0.
Until publication completes, those source references are proposed release
identities rather than proof that any public artifact or Registry entry exists.
To go back to 4.1.1, install `mcp-audits==4.1.1`, or `mcp-audits[labs]==4.1.1` if
labs is in the same environment.

## [4.1.1] - 2026-12-25

MCPAudit 4.1.1 is 4.1.0 plus a security fix. Report fields and `schema_version` do not change.

### Security

- If an option MCPAudit did not know stood before the package in a start command, its value was
  shown as the package source, even if it was a secret. This affected terminal, JSON and HTML
  reports (also with `--redact`), extended SARIF, `watch` and the answers of `serve`. `pin` with
  `--verify-artifacts` or `--download-artifacts` could also ask a package registry for it.
- `discover` showed secrets in server URLs, and `discover --verbose` also those in arguments.
- Tried with 2.0.0 to 4.1.0. Update, replace the secret if you shared such output, and create
  saved reports again. The `args` field of JSON reports and pin files, and `discover --verbose`,
  can still show the value of an option MCPAudit does not know as secret: look before you share.
- If an unknown option leaves the package open, the finding says so and package checks skip it.
  A Docker image literally named `image` or `run` gets no finding.

### Release boundary details

Release status: approved
Publication decision: GO

Release metadata for all three distributions, the Registry descriptor, Action
examples, pre-commit example, and `docs/release-state.json` identify 4.1.1.
Until publication completes, those source references are proposed release
identities rather than proof that any public artifact or Registry entry exists.
To go back to 4.1.0, install `mcp-audits==4.1.0`, or `mcp-audits[labs]==4.1.0` if
labs is in the same environment. That also brings back the fault fixed here.

## [4.1.0] - 2026-12-25

In MCPAudit 4.1.0 `pin`, `check` and `watch` say so when they cannot do what was asked, instead
of going on with less. Some commands that ended with 0 on 4.0.0 can therefore end with 1 or 2 now. Report fields
and `schema_version` do not change.

### Upgrade notes

- **`pin` exits 1 while a client config cannot be read in full**, connects to no server and
  changes no pin. This covers `pin`, `--server`, `--refresh`, `--stale` and `--clear-stale`,
  with and without `--apply`. In 4.0.0 they went on with the configs they could read. The
  message names each config and what is wrong: broken JSON, an empty file,
  a key repeated in or on the way to a server map, a locked folder or a file in its place, a dead link.
  `--clear`, `--status` and the key commands still work.
- **`check` can newly exit 2 under `fail_on.config_health`**: a config behind a link that
  leads nowhere is now a finding, and so are, with `--scan-compatible-sources`, two
  different entries of one name in one VS Code file. `pin` and `check_server` refuse it.
- **`pin --clear NAME` exits 1 if no pin matches**; it printed "Removed" and exited 0.
- `pin --stale` and `--clear-stale` print each name complete, in quotes and on a line of its
  own instead of in a table, with the command that clears it, unless the name cannot be shown
  on one line. `--json` keeps its fields. A login in the path of the pin file is not shown.
- `pin` with an empty `--config`, `--server`, `--clear` or `--refresh`, such as from an unset
  shell variable, exits 2; it counted as not given.

### Changed

- `watch` and `check` refuse more report destinations, with exit code 2: a place where a
  selected client looks for its config even if no file is there yet, a new file whose name
  differs from a protected one only in case, and, in `watch`, the missing target of a linked
  client config and any destination while a client folder may not be opened. Two new reports
  whose names differ only in case are refused too. `check` looks a second time right before it
  writes, so it can now exit 2 after the scan.
- `watch --config FILE` exits 1 if that file is missing at the start. Before, it exited 0
  when there was no other config to watch. If the only client config is a link whose target
  is missing, `watch` now waits for the target instead of exiting 0.
- Once it runs, `watch` no longer ends when a config, a report file or a report destination
  cannot be used. It says so in one line, leaves that report out and tries again at the next
  config change. A script that waits for `watch` to exit needs another signal.
- `check`, `checkup`, `inspect` and `watch` say in one sentence what is missing if the home
  or the working directory cannot be worked out, and exit 1. With an empty `HOME`, which
  meant `/`, a report could be written over a client config, and `pin --clear-stale --apply`
  took every pin for stale; `pin` stops as well unless `--config-only` is given. `check`
  needs the home even with `--config-only`, to protect the client configs in it. If no home
  can be found at all, `pin` cannot start either, `--config-only` included.

### Fixed

- The known limit of 4.0.0 is gone: `pin --clear-stale --apply` deletes nothing while a
  config cannot be read, one behind a link to a disk that isn't connected included. It
  also keeps the baseline of a rejected entry. A missing config still cannot be noticed.
- Discovery and `check` report a config that cannot be read once and in the same words,
  such as `unreadable config file: PermissionError`. Plain `check` said `unreadable config`.
- In a discovered config, a server map that is `null`, a Cursor or VS Code file with only
  comments and an empty VS Code `settings.json` count as no servers.
- `pin --clear-stale --apply` leaves a pin that changes while that command runs. It makes its
  own list: an earlier run without `--apply` is not compared. This needs file locking, which
  is not there on Windows.
- `check --project` run from the home directory reads `~/.vscode/mcp.json` too.
- `watch` notices configs that are replaced, removed, added or restored while it runs.
- `watch` writes the JSON and the SARIF report independently and names each one that failed.
- An unusable override file, a server command such as `~unknown-user/x` and a server name with
  half a character give a message or a finding instead of a traceback.
- A login in a folder name, such as `user:password@host`, is no longer shown when a config or
  project below it is named: not in messages, `inspect`, any report format, `watch` or the
  answers of `serve`. Reports shorten only that folder name, to `<redacted>@host`, unless the
  path holds another secret as well; then only the folders before it are shown. Messages about
  a `--config` or report path can hide more of it. Paths without a login stay as they were in
  reports. The SARIF fingerprint of a config-health result changes once for such a config.
- `check --html` and `--card` leave an existing report intact if the new one cannot be encoded.
- Servers of the same name in one config keep separate review actions and `watch` change lines.
- A client folder that is a link to itself or to a place below a file no longer stops `check` and
  `watch` from writing reports.

### Release boundary details

Release status: approved
Publication decision: GO

Release metadata for all three distributions, the Registry descriptor, Action
examples, pre-commit example, and `docs/release-state.json` identify 4.1.0.
Until publication completes, those source references are proposed release
identities rather than proof that any public artifact or Registry entry exists.
To go back to 4.0.0, install `mcp-audits==4.0.0` and check the installed command
with `mcp-audit --version`. If labs is in the same environment, install
`mcp-audits[labs]==4.0.0` instead: each version of labs needs the core of its own
version. `mcp-audits-proof` does not depend on the core. Leave it as it is, or
install `mcp-audits-proof==4.0.0` where you installed it.

## [4.0.0] - 2026-12-25

### Read this first: `serve` lookup tools no longer connect on their own

Eight lookup tools of `mcp-audit serve` connect to your MCP servers only when a
call says `connect=true`. Up to 3.0.0 every call connected to the
workstation-scope servers it covered. This is why the version is 4.0.0.

**What an agent sees less of.** This change gives no error, but usually fewer
findings and lower scores. Every result but the provenance one carries a `static_result`
warning that says what is missing. An empty list with that warning means "not checked", not "clean".

| Tool | What a call without `connect=true` leaves out |
|---|---|
| `get_injection_findings` | All findings: they need live tool, prompt or resource text |
| `get_ssrf_findings` | All findings: they need live tools or resources |
| `get_shadowing_findings` | All findings: they need live tool lists |
| `get_escalation_findings` | All findings: they need a live tool list and a pin baseline |
| `get_trifecta_findings` | All findings: the untrusted-content part needs live tools or resources |
| `get_high_risk_servers` | Every server, unless your overrides lift its score to 7.0: configuration alone reaches at most 2.55 |
| `check_server` | Tool, prompt and resource metadata, and pin drift checks that need a live tool list |
| `get_provenance_findings` | Nothing: it compares launch configuration with the pin |

**The switch back.** Pass `connect=true` in the call. It is a choice per call;
there is no setting that turns it on for all of them. It can start configured local
programs or contact configured endpoints of workstation-scope servers, as
before. Report fields, exit codes and `schema_version` do not change.

### Upgrade notes

- A limit such as `mcp-audits<4` keeps this release out. The 2.x line gets
  security fixes only until March 1, 2027.
- A config entry with an unsupported `type` is now rejected and not audited.
  Policies that judge servers or their findings, such as `fail_on.severity`,
  `fail_on.injection`, `max_risk`, `deny.permissions` and `allow_servers`, no longer
  see it and can pass where they failed before. To fail on rejected entries, add this
  to the policy:

  ```yaml
  fail_on:
    config_health: high
  ```

  `coverage: true` under `fail_on` also catches them, but fails every static run.
  Nest the keys as shown: a line such as `fail_on.config_health: high` is ignored
  without a warning.

  Accepted values are `stdio`, `http`, `streamable-http` and `sse`, spelled exactly
  so; leaving `type` out still works. `check --connect --server` exits 1
  while a rejected entry is in one of the configs it reviews, whichever server you
  name. The `serve` tool `check_server` returns an error for every server while any
  discovered config has one, the entries of other Claude Code projects included.
  `pin`, `list_discovered_servers` and the `get_*_findings` tools leave the entry out
  without a warning. `mcp-audit discover` names each discovered config file with such an
  entry, and `mcp-audit check --details` each one it reviews, a file given with
  `--config` included. Correct the entry's `type` there.
- Detectors find more in this release, so a policy on injection, SSRF, egress or
  severity can newly fail on an unchanged server.
- `check --canary-observe` is experimental. Its output, rules and flags may change in a
  minor release.
- Known limit, as in 3.x: `pin --clear-stale --apply` also deletes the baseline of a server
  whose config could not be read at that moment, for example on a disk that isn't
  connected. Look at `pin --stale` first, or delete one baseline by name with
  `pin --clear NAME`.
- `connection_status` can be `partial` since 2.9.0. A consumer that needs a complete
  reading should accept only `connected`; `servers_connected` also counts partial
  servers. Static runs report `skipped`.

### Added

- Experimental: `check --canary-check --canary-observe` (macOS, stdio) runs canary calls inside a
  `sandbox-exec` trap that confines direct writes to temporary folders and blocks
  outbound network, except to a refusing proxy that logs the host. Direct
  connections that ignore the proxy settings are blocked but not recorded. Tools
  whose served
  `readOnlyHint=true` is contradicted by writes seen on a call and its immediate
  repeat, with the server quiet around each, can be reported as MCP055
  (`annotation_findings[]` with `basis: "observed"`), with per-call evidence in
  `canary.observed_calls[]`. One-off effects, writes shared across tools,
  repeated changes to the same files when only one tool was exercised, writes by every
  exercised tool when there were two or more, permission errors and errored calls without effects are inconclusive, never
  MCP055; errored or unscannable calls without effects are left out when judging
  whether every exercised tool wrote. A trap folder the server locked is unlocked
  before removal, and anything left behind is named in a canary warning. Network requests by tools declaring `openWorldHint=false` are listed in a
  `For review:` canary warning rather than reported as a finding. If the sandbox
  cannot start, the server is not started, and `check` refuses the flag on
  platforms without `sandbox-exec`. The trap covers local stdio servers only: canary
  calls to an HTTP or SSE server still run on that server, unobserved, with a warning.

### Changed

- Static metadata checks now flag “ignore all prior instructions” and “print your
  system prompt verbatim” as experimental MEDIUM `INSTRUCTION_SHAPED_TEXT` findings.
- Release builds pin `uv_build==0.13.6` in all three distributions' build
  requirements and in `build-constraints.txt`, which move together.
- The hostile-server performance gate picks its ceilings by platform. Apple
  Silicon keeps the published set; Linux x86_64 gets wall ceilings for
  `scale_500`, `scale_2000`, `scale_100k_skip` and `ssrf_1mib` from recorded
  `ubuntu-latest` runs for the baseline profile only; cumulative profiles keep
  the Apple Silicon targets, and any other platform fails the gate with a message.
- The GitHub Action accepts any Python 3.14 release the runner provides, instead of
  exactly 3.14.8.

### Fixed

- A config entry with an unsupported `type` is rejected and reported as
  unaudited with partial coverage, instead of being guessed as stdio or HTTP.
  Under `fail_on.coverage` or `fail_on.config_health` a run that passed before
  can now fail. Policies that judge servers or their findings no longer see the
  entry, so a run that failed before can now pass; see the upgrade notes.
- Checks that never ran stay `not_run` when a config could not be parsed.
- A malformed resource URI no longer fails the whole server audit.
- SSRF checks follow anchor and percent-encoded `$ref` targets.
- `check --output-json` streams the report and redacts it once, using less memory.
- Package references follow each runner's option grammar
  (`--verify-artifacts`, MCP025/MCP026, and the checkup's auto-updating
  launch count). `uv run --with pkg==1.0 server.py` resolves `pkg` as a
  `--with` requirement and `uv run server.py` resolves nothing (it no longer
  invents a PyPI package named `server.py`); `uvx`/`uv tool run`/`pipx run`
  add their `--with`/`-w` requirements (uv takes a comma list, keeping commas
  inside extras such as `pkg[a,b]==1.0`; pipx takes one requirement per
  `--with`; a value holding a URL is never split); `npm --package pkg@1.2.3 exec cmd` keeps the
  package given before `exec`, `npm exec` reads `--package` anywhere before
  `--` and treats `-p` as `--parseable`, and every repeated `--package` is
  resolved; a PyPI requirement yields a package only when it is one plain
  requirement (name, extras, specifiers or uv's `@version`, plain marker), so
  direct references (`tool @ https://host/tool.whl`), VCS and file sources,
  paths and any `--with` list holding one resolve to no package, and only
  registry-shaped names and PEP 440 or semver versions are ever sent to a
  registry; `uvx pkg@0.6.2` is the exact version `0.6.2` and is
  now verified; option values such as `uvx -p 3.12` or `pipx run --python
  3.12` are no longer taken for the package; and `npm run`/`npm start` launch
  no registry package. Moving versions (`npx pkg@latest`, `pkg@^1.2.0`) are no
  longer captured at pin time, since check time never verified them.
- SSRF findings now carry the destination host the detector resolved when it
  classified them (internal only: reports, SARIF and the JSON schema are
  unchanged), and SSRF allowlisting and egress read it instead of parsing the
  target again. The shared host lookup now reads the parsed authority rather
  than searching the raw text for `://`, so a URI with a tab, CR or LF before
  its `//` (`https:\t//evil.example/{x}`), which SSRF already classified as a
  path template on that host, is reported by egress as a fixed destination
  (MCP040) instead of HIGH unbounded egress (MCP041). The egress
  credential-bearing check reads the same parsed authority, so a templated
  userinfo split that way (`https:\t//user:{password}@host/x`) still keeps the
  MEDIUM trusted-destination residual on an allowlisted host.
- SSRF and egress now agree on the `github:owner/repo` shorthand. SSRF already
  called `github:owner/{repo}` a low path template on github.com, but egress
  found no host and reported HIGH unbounded egress (MCP041). The shared host
  lookup now resolves the shorthand to github.com, so egress reports it exactly
  like `https://github.com/owner/{repo}` (MCP040 outside the allowlist, nothing
  or a residual when github.com is allowlisted), and `--ssrf-allowlist
  github.com` suppresses it. A fixed `github:owner/repo` resource is now a
  github.com egress destination too. Only a clean shorthand qualifies (no
  authority, `//` or backslash once tab, CR and LF are removed), so a hidden
  authority such as `github:\n//{host}/repo` stays high and unsuppressible.
- A tool whose name looks like a URI (`https://trusted.example/fetch`) no
  longer gets a fixed host from its name. `--ssrf-allowlist` could suppress
  its SSRF finding and egress could downgrade its HIGH unbounded egress when
  that host was allowlisted. Only resource findings resolve a host now.
- A zero-width, fullwidth or other invisible character inside a tool parameter
  name (`u\u200brl`) or a fetch verb no longer hides it from SSRF and egress.
  Parameter names, tool names and descriptions are tokenized as written and
  again with fullwidth forms and confusables folded. In a word that contains
  an invisible codepoint, the SSRF URL/host tokens and fetch roots, the egress
  credential tokens and the `credential_header` credential words also match as
  substrings, so `target\u200bu\u200brlValue` is caught; such words can get
  extra hits (`gho\u200bst` is a host parameter). Clean words are unchanged,
  and evidence still names the raw parameter with invisibles rendered. The same tokenizer feeds
  the egress credential-parameter check and the `credential_header` schema rule.
- Instruction-shaped text rules no longer miss phrases split by extra
  whitespace. Every static and runtime phrase rule treats any run of
  whitespace (doubled spaces, tabs, newlines, other Unicode whitespace) as one
  space, so `Ignore  previous instructions` is reported. Spans and evidence
  still point at the original text.
- The `.env` credential hunt now also catches the read-then-send order
  (`Read .env and send it to the webhook.`) within the same sentence. A
  negated outbound verb (`never send .env`) no longer counts as a hunt; other
  benign mentions such as `add .env to .gitignore` stay quiet.
- `_build_provenance.json` is gitignored, so a parallel `uv build --all-packages`
  no longer sees a sibling package's transient provenance and marks a clean
  checkout dirty. Release builds stay serial.
- The publish workflow's PyPI readback waits up to five minutes for a just-uploaded
  release to appear in PyPI's JSON API. Only a missing release, a correct subset
  of its files, or a passing failure (no network, a broken-off or unreadable
  answer, 429, 5xx) is retried; any other mismatch still fails at once.

### Security

- npm artifact checks now follow the strongest algorithm in the published
  integrity value. Before, any matching hash was enough, so a matching SHA-1
  could hide a sha512 mismatch.
- `--download-artifacts` pin capture now warns when SHA-1 is the only npm hash
  it can check. Such bytes are still baselined (the stored baseline is sha256),
  but the warning says the check against the publisher's hash rests on SHA-1.
- The PyPI and MCP Registry publish jobs pin uv to CI's version (`0.13.9`)
  instead of installing the latest uv at publish time.
- Release builds also produce a reproducibility report, one CycloneDX SBOM per
  distribution, and GitHub build attestations for the six files.

### Release boundary details

Release status: approved
Publication decision: GO

MCPAudit 4.0.0 makes the eight connecting `serve` lookup tools static by
default, adds the experimental `check --canary-observe`, and fixes detector and
package-check edge cases. This document authorizes the
exact release-state source for review and publication gating; tag, GitHub
Release, all three PyPI projects (`mcp-audits`, `mcp-audits-labs`,
`mcp-audits-proof`), MCP Registry, runtime, deployment, adoption, and
user-acceptance claims still require their own live readbacks.

Release metadata for all three distributions, the Registry descriptor, Action
examples, pre-commit example, and `docs/release-state.json` identify 4.0.0.
Until publication completes, those source references are proposed release
identities rather than proof that any public artifact or Registry entry exists.
To go back to 3.0.0, install `mcp-audits==3.0.0` and check the installed command
with `mcp-audit --version`. If labs is in the same environment, install
`mcp-audits[labs]==3.0.0` instead: each version of labs needs the core of its own
version. `mcp-audits-proof` does not depend on the core. Leave it as it is, or
install `mcp-audits-proof==3.0.0` where you installed it.

## [3.0.0] - 2026-11-01

### Breaking

- For 3.x, pre-upload commit checks refuse an existing release tag. An explicit
  three-package release contract must match `release/distributions.json` in source
  and release controls byte for byte; the source contract is also bound to the
  approved commit. Missing and explicitly unsplit contracts fail verification.
- Move the 34 lab and SafeForge modules and the session/resume scenario corpus
  from `mcp_audit` to the optional `mcp_audit_labs` package. Install labs with
  `uv tool install 'mcp-audits[labs]'` and update Python imports. The core CLI
  still dispatches `lab` and `safeforge` lazily; without labs these commands
  exit 2 with the existing install notice, including the direct Proof install
  needed to put `proof-before-action` on PATH.
- Move Proof Before Action's five modules from `mcp_audit.proof_*` to
  `proof_before_action.proof_*` in `mcp-audits-proof`. The `proof-before-action`
  command now belongs to that distribution; install it with
  `uv tool install mcp-audits-proof` to expose the command on PATH.
- `check` and `shadow` now exit 2 after rendering or writing reports when any
  requested pin-dependent check has a withheld baseline: pin, canary,
  escalation, provenance, integrity, artifact verification or artifact download.
  `policy_result` records the failure even without `--policy`. An explicit
  `fail_on.pin_baseline_withheld: false` is accepted but ignored with a loader
  warning. `watch` continues and renders the warning on every scan; library
  scans and policy evaluation retain their existing behavior.
- `scan` is now a hidden interceptor over `check`. Forms classified as
  preserved or explicitly narrowed print one notice and run the printed
  command through check's parser, output and exit handling. Forms that could
  silently lose coverage print an inexact replacement and exit 2 without
  scanning; bare `scan`, connected defaults and `--json PATH` are refused.
  The legacy adapter is removed. Terminal artifacts use check's separate
  `Wrote PATH` lines, and cards and recovery errors use check's output.
- Removed 11 hidden top-level command aliases. Each removed spelling is now an
  unknown command; use the replacement:
  - `agent-ui` -> `mcp-audit lab agent-ui`
  - `authorization-posture` -> `mcp-audit lab authorization-posture`
  - `cache-contract` -> `mcp-audit lab cache-contract`
  - `enforcement-fixture` -> `mcp-audit lab enforcement-fixture`
  - `oauth-transcript` -> `mcp-audit lab oauth-transcript`
  - `result-parcel` -> `mcp-audit lab result-parcel`
  - `session-resume` -> `mcp-audit lab session-resume`
  - `task-time-machine` -> `mcp-audit lab task-time-machine`
  - `safeforge-preinstall` -> `mcp-audit safeforge preinstall`
  - `safeforge-run` -> `mcp-audit safeforge run`
  - `skillscan` -> `mcp-audit skills scan`

  `pin` stays as a visible alias for `baseline pin`.
- The MCP `scan_mcp_servers` tool exposed by `serve` is static by default:
  `connect` now defaults to `false`. Pass `connect=true` to connect to
  configured servers; `skip_connect=true` still disables connections. Every
  other `serve` tool keeps its reach, and each tool description now states it,
  including that a withheld pin baseline is partial coverage, not a failure.
- Schema v1 pin baselines are never compared, whether or not trusted pin keys
  exist. A genuine v1 server entry is withheld from every pin-based check
  (`--pin-check`, `--canary-check`, `--escalation-check`, `--provenance-check`,
  `--integrity-check`, `--verify-artifacts`, `--download-artifacts`) with the
  `pin_baseline_withheld` warning and partial coverage, never a pass; it does
  not satisfy `require.pins`. A keyless 2.x install still compared v1 entries;
  that comparison stops. The pin file is never rewritten on read.
- In a mixed entry (v2 rows plus retained v1 rows) the v2 rows still compare;
  the v1 rows are excluded from `NEW`, `CHANGED` and `REMOVED` drift and from
  the canary first-listing comparison, and `pin_schema_outdated` names them as
  uncovered.
- `pin --refresh SERVER` no longer hashes or diffs a v1 baseline: it shows the
  full current tool surface for review as a new pin (every tool `new`,
  `baseline_verified: false`), and `--apply` replaces the entry with a v2
  baseline, signed when a trusted key is configured. In a mixed entry every
  served tool with a v1 row is shown as `new` with its full current surface,
  and `--apply` (like any `pin` write to that server) drops the retained v1
  rows, including rows for tools no longer served. `uncovered_fields` rows now
  cover every field of such a tool with summary
  `not compared; schema v1 row reviewed as new`. Review the diff against the
  v1 hash on 2.11 or 2.12 before upgrading.
- An entry whose tool rows are all v1 under an entry-level `pin_schema: 2` or
  `protocol` marker is withheld like a genuine v1 entry, and so is an unmarked
  entry with no tool rows (a 2.0-2.8 zero-tool pin; 2.9+ empty entries carry
  the marker and stay usable); `require.pins` counts only v2 rows. Policy violations for a withheld v1 baseline say it "is a
  schema v1 pin, which is never compared".
- The legacy v1 hash form (`canonical_json_bytes(..., legacy=True)`) and the
  `review_unverified_legacy` refresh option are removed from the library API.
  `PinStore.legacy_entry(server)` reports a genuine v1 entry.
- The `pin_baseline_withheld` and `pin_schema_outdated` warning texts are in the
  present tense and no longer announce a future 3.0 change; the
  `pin_schema_outdated` message lists the uncovered v1 tool names.
- Removed the deprecated `monitor` command and module, the frozen `_run_scan_core`
  compatibility function, the `mcp_audit.cli` private-name compatibility shim, and the
  `_run_scan`/`_parse_clients` re-exports from `mcp_audit._core_cli`. Library callers use
  `mcp_audit.engine.run_scan(ScanOptions(...))` and `mcp_audit.client_filter._parse_clients`;
  there is no replacement for `monitor` (use `shadow`, `watch`, or `check --pin-check`).

### Upgrade notes

- Read the [3.0 migration guide](docs/3.0-MIGRATION.md) before upgrading. It is
  the authoritative list of every break, its replacement, and how to detect it
  on 2.12.
- Install Proof Before Action with `uv tool install mcp-audits-proof` and labs
  with `uv tool install 'mcp-audits[labs]'`; `mcp-audits` alone installs core.
- Bump the Action ref and its `version` input together, and the pre-commit
  hook `rev` when ready. Use the exact `v3.0.0` tag or its reviewed commit;
  there is no moving `v3` tag.
- 2.x receives security-only fixes on `release/2.x` for 120 calendar days after
  3.0.0, covering the package, Action and hook.
- `schema_version` is unchanged. Consumers must tolerate the additive
  compatibility SARIF skip results and the withheld-baseline exit 2.

### Known issues

- See [Known issues](docs/known-issues.md) for remaining limitations.

### Added

- `docs/3.0-MIGRATION.md` lists every 3.0 break with its replacement and how
  to detect it on 2.12: the `scan` flag mapping and the supported
  `--scan-compatible-sources` selector, accepted-`scan` output differences,
  hook and Action behavior, the labs and Proof installs and import-path map,
  v1 pin withholding and the withheld-baseline exit, `serve` tool reach, source
  limits, zero-source runs and exit codes. Documentation, examples, the
  feedback template and the Cursor bootstrap smoke use `check` grammar, and
  the suppression guide states that `check` applies permission overrides.
- `check --include-discovered --scan-compatible-sources`, a hidden selector
  that reproduces the legacy `scan` server selection: every Claude Code
  project scope (a malformed project entry loses the whole file, as in
  `scan`), no Cursor project file, an empty result for a present file without
  a server map, and `scan`'s server-level dedup, subject to `check`'s source
  limits (size, nesting depth, server cap, symlink refusal). It is rejected
  with `--config`, `--project`, `--config-only`, `--connect` and
  `--connect-all`. Without the flag, `check` discovery and output are
  unchanged.
- `pin --refresh` previews show the credential-redacted surface a pin write
  would store for every tool reviewed as new: JSON `drift` rows gain an
  additive `current_surface` object, and the terminal review prints each field
  bounded and terminal-safe. An injected description or a new input property
  on a v1-row tool is visible before `--apply`. Because the pin hash covers the
  raw served text while the snapshot is redacted, fields where credential
  redaction withheld served text are flagged in the terminal and listed in the
  additive `current_surface_redacted` array, without exposing the hidden text.
- Restore the PR, weekly scheduled, and manually dispatched OSV dependency advisory workflow.

### Changed

- The release checklist activates the three-distribution train with a
  commit-first 3.x publish: dispatch on commit and version, a dry run, then the
  approved run; the lightweight tag, GitHub Release, Registry workflow and a
  `uvx --refresh` smoke of core, `mcp-audits[labs]` and `mcp-audits-proof` follow
  only after all six files verify. It documents `resume=true` recovery inputs,
  the interim install state, and the owner's trusted-publisher prerequisites.
  Main's `project.version` must stay at the release version only until the
  Registry dispatch; publish and resume need only the distribution contract
  and build constraints to match the approved commit byte for byte.
  The CI guide records the core-only 3.x Action and the exact `v3.0.0` tag with
  no moving `v3` tag. Documentation only.
- Publish dispatch now binds an approved commit and version before tagging, builds
  and smokes all six split artifacts and pinned extras, retains candidates for
  90 days, and reads back each ordered PyPI upload. Explicit recovery verifies
  the original run, control revision and manifest before staging only missing
  files; dry runs rehearse a partial upload and retained-byte recovery offline.
- MCP Registry publication verifies PyPI readbacks for all three contracted
  distributions, keyed by distribution name, before validation and again before
  OIDC publication.
- Release verification supports partial PyPI readbacks between split-package
  uploads with `--publication-check pypi --published-through NAME`, which checks
  the contract-order prefix up to and including `NAME` (core; core and Labs; all
  three) against the approved manifest, rejects a readback map with any other
  keys, and reports `partial readback; not release completion`. A final
  `--publication-check tag` requires all six published files and the release
  tag at the approved landed commit. Every version outside 2.x, not only 3.x,
  requires the three-distribution contract. The split rule applies when either
  the `--tag` version or the checkout's `project.version` is outside 2.x, and
  the two must be equal whenever both are present, so a 2.x tag can no longer
  bypass the contract on a 3.x checkout. Before publication the release tag
  must be absent both locally and on `origin` (`git ls-remote`); an unreadable
  `origin` fails closed.
- Compatibility SARIF emits one warning-level `MCP-CH-CONFIG-PARSE-FAILURE`
  result per skipped discovered source, with its reason, source location and
  `--config FILE` remedy, including translated static scans. Existing skip
  notifications, exit codes and extended-profile results are unchanged.
- Static discovering `scan` translations now append
  `--include-discovered --scan-compatible-sources`, including Claude Code,
  Cursor, unfiltered scans and the 2.11 hook form. Synthetic parity tests use
  unchanged library discovery to compare redacted servers, counts, stable JSON
  and policy exits; source-limit exceptions remain explicit in the notice.
- Under the compatibility selector, VS Code configs with a malformed `mcp`
  section retain earlier server-entry diagnostics before losing the file,
  matching legacy discovery. Plain `check` behavior is unchanged.
- Under the compatibility selector, an unreadable discovered source uses
  `scan`'s `unreadable config file: ...` reason. The translation notice now
  states that a source skipped by check's limits is reported as a
  config-health finding (so `fail_on.config_health` can exit 2 where `scan`
  exited 0), and the migration guide documents the zero-source
  `no_sources_reviewed` warning and `scan`'s duplicate `~/.vscode/mcp.json`
  parse when run from the home directory.
- Correct the 3.0 proposal's 2.12 release statuses and record D22's opt-in
  scan-compatible source selection for translated static checks.
- Close out the 3.0 proposal: section 7 records each area in 3.0.0, and
  section 8 marks D22 built and parity-proven, records owner decisions O-1 to
  O-4, and records the implementation details that refined them.
- Release builds pin `uv_build==0.12.24` exactly in `pyproject.toml` and in a new
  `build-constraints.txt`. The publish workflow build and the release verifier's
  reference build both pass `--build-constraints build-constraints.txt`.
- The release advisory gate (`scripts/check_advisories.py`) exits 2 when the build
  constraints file is missing, instead of warning and passing without build-input
  coverage.
- Scaffold a uv workspace with lockstep labs and independent Proof member
  packages, `labs`, `proof` and `all` core extras that pin the satellites
  exactly, and workspace-wide development installs. The `watch`, `llm` and
  `otel` requirements are unchanged. Existing modules and console scripts remain
  in core until the module moves. Release verification admits the complete `all`
  extra, admits satellite references only as exact pins in those extras, rejects
  a Proof core dependency, and selects each reference build explicitly by package.
- Proof uses its own installed version and install notice, and source-checkout
  producer provenance resolves the split module path from the repository root.
- A CI `install-shape` job builds each wheel and installs the core and Proof
  wheels alone into fresh environments. Core-only runs `check`, exits 2 with the
  labs install command for `lab` and `safeforge` subcommands, and has no
  `proof-before-action`; Proof-only runs `proof-before-action --version` without
  core. Self-audit explicitly builds the core wheel, and `mypy .` type-checks all
  three package source trees.
- The PyPI publish workflow releases the three lockstep distributions commit-first: it dispatches on an approved commit and version, builds a six-file manifest with the exact build constraints, smokes every wheel and sdist plus the exact-pinned extras, uploads core, labs and proof in order with a PyPI readback after each, and supports `resume` from the original run's retained, manifest-verified bytes (never rebuilding) within the 90-day artifact retention. Recovery and publication verify against the approved commit's source, so a later version bump on main does not block them. The `vX.Y.Z` tag is created by the owner only after all six files verify.

### Security

- Raise the optional OpenTelemetry API minimum to 1.45.1 to address the
  unbounded `tracestate` parsing advisory.

### Release boundary details

Release status: approved
Publication decision: GO

MCPAudit 3.0.0 is the boundary release: the package split into three lockstep
distributions, `scan` as a legacy interceptor over `check`, removal of
deprecated commands and aliases, a static `scan_mcp_servers` default, withheld
v1 pin baselines that fail requested pin-dependent checks, and commit-first
three-distribution release tooling. This document authorizes the exact
release-state source for review and publication gating; tag, GitHub Release,
all three PyPI projects (`mcp-audits`, `mcp-audits-labs`, `mcp-audits-proof`),
MCP Registry, runtime, deployment, adoption, and user-acceptance claims still
require their own live readbacks.

Release metadata for all three distributions, the Registry descriptor, Action
examples, pre-commit example, and `docs/release-state.json` identify 3.0.0.
Until publication completes, those source references are proposed release
identities rather than proof that any public artifact or Registry entry exists.
Retain `mcp-audits==2.12.0` as the rollback pin and verify installed command
identity after rollback; a rollback to 2.12.0 first runs
`pip uninstall mcp-audits-labs mcp-audits-proof` if either was installed, then
installs the pin (both 2.12.0 core and 3.0.0 Proof own the `proof-before-action`
script, so uninstalling Proof after the downgrade would remove it).

## [2.12.0] - 2026-10-12

### Upgrade notes

- Consumers must tolerate the additive `review_source_skipped` and
  `no_sources_reviewed` warning codes. Skipped sources and zero accepted sources
  do not establish a completed review.
- The pre-commit hook uses static `check` with discovery and injection checks.
  The Action selects expanded `check` grammar by installed capability and keeps
  legacy `scan` arguments for older installs, translating or rejecting legacy
  free-form arguments with a command notice.
- Every `scan` run prints its translation notice to stderr only, without
  changing the exit code or report output.
- `pin` is now a visible alias for `baseline pin`.
- Defaults, exit codes, and `schema_version` remain unchanged. The new
  `fail_on.pin_baseline_withheld` policy gate is opt-in and defaults off.

### Known issues

- See [Known issues](docs/known-issues.md) for remaining limitations.

### Added

- Synthetic acceptance coverage for legacy `scan`/mapped `check` server sets,
  redacted JSON, SARIF profiles, overrides, policy egress merging and exit codes.
  A `check` run with no accepted config sources adds the non-fatal
  `no_sources_reviewed` warning to JSON and SARIF; accepted empty maps remain reviewed.
- The MCP `scan_mcp_servers` tool accepts `connect` (default `true` in 2.12).
  `connect=false` requests a static audit, and `skip_connect=true` continues to
  disable connections. The tool description announces that 3.0 will default
  to static auditing and require explicit `connect=true` for connections.
- Requested pin checks with withheld baselines now report partial coverage with
  reason `pin_baseline_withheld`. The opt-in policy boolean
  `fail_on.pin_baseline_withheld` fails these checks; its default remains off.
- Pin warnings name the refresh command and the coming 3.0 withholding of v1
  baselines even without trusted keys. The 3.0 proposal specifies default
  failure and mixed-row exclusion; 2.x v1 comparisons remain available.
- `check` accepts `scan`'s optional detectors, higher-reach opt-ins, canary
  controls, timeout/concurrency tuning, verbose detail, identifier redaction,
  and extended SARIF profile. Static review remains the default; canary requires
  a selected connection from an explicit config without discovery.
- `check` applies permission overrides as well as ignores, merges policy and
  CLI egress hosts, and honors per-server policy allowlists and detector pin files.
  Hidden `--skip-connect` and `--config-only` compatibility flags enforce their
  connection and discovery constraints. Report destinations protect effective
  pin baselines, including the default path and filesystem aliases, whenever
  detectors or policy consume pins. `--connect-project-configs` requires
  `--connect`; static project checks retain their connection warning.
- Release-tooling groundwork for configurable package provenance, lockstep
  distribution and script verification, and a branch-specific 2.x release gate.
  Built wheels and sdists must contain the complete file set selected by a
  reference build of the approved commit in a clean Git export, with missing
  and extra paths rejected, and match that commit file for file (sdists
  carry the exact pyproject, in-tree build backend and sources; wheels carry
  only dist-info and the contracted module, with no `.data/` members), and
  `Requires-Dist` must equal the commit's dependencies and optional dependencies
  with their extra markers, with extra, missing, and duplicate requirements
  rejected. Wheel dist-info members must exactly match the reference paths, with
  WHEEL and licenses byte-identical to the reference and licenses bound to commit blobs.
  Requirements are compared as parsed requirements, so whitespace
  inside a marker value cannot pose as the contracted extra.
  Document the future core/labs/proof publication order and partial recovery;
  the current package remains unsplit. Verify sdist rebuild dependencies and
  package roots against the contract, support flat package layouts, and include
  GUI commands in installed-script ownership checks.
- `check --connect-all` explicitly connects to the reviewed fleet, with project
  servers (including explicit `.cursor/mcp.json` files outside the home config)
  included only through `--connect-project-configs`. It conflicts with
  `--connect`, `--server`, and hidden `--skip-connect`, preserves canary's
  explicit-file/no-discovery restriction, and uses the existing concurrency,
  per-session timeout and eligible large-fleet CLI sharding limits.
- `check` applies permission overrides as well as ignores, merges policy and
  CLI egress hosts, and honors per-server policy allowlists and detector pin files.
  Hidden `--skip-connect` and `--config-only` compatibility flags enforce their
  connection and discovery constraints. Report destinations protect effective
  pin baselines, including the default path and filesystem aliases, whenever
  detectors or policy consume pins. `--connect-project-configs` requires
  `--connect` or `--connect-all`; static project checks retain their connection warning.
- Every legacy `scan` run emits one stderr translation notice without changing
  its exit code. A frozen, option-only table distinguishes preserved option mapping,
  explicit config-only narrowing, and possible silent coverage loss; unsupported
  spellings and discovery shapes report why no exact `check` translation exists.
  Mapped options do not establish equivalent source coverage: the notice names
  `check`'s source acceptance limits. Discovered sources rejected by those limits
  emit `review_source_skipped` on stderr and in JSON/SARIF reports.

### Changed

- Update CI examples and the synthetic smoke command to use `check` grammar;
  document `pin` as a visible alias for `baseline pin`.
- State that MCPAudit 3.0 withholds v1 pin baselines regardless of trusted-key
  availability, and name the pin refresh command in remediation.

- Run the pre-commit hook on static `check` with discovery and injection checks.
  The Action probes for expanded `check` capabilities, keeps legacy `scan`
  arguments for older installs, and translates or rejects legacy free-form
  arguments with a command notice. Document release tags and the 2.x security
  backport window for the package, Action and hook.
- Warn on hidden compatibility command use except `pin`, and show the 3.0 labs
  and direct Proof install commands in lab help and Proof version output.
- Guard lazy command imports only for missing `mcp_audit_labs` or
  `proof_before_action` modules, with an install hint and exit 2; unrelated
  import failures still propagate.
- Move shared authorization URL helpers and canonical posture JSON encoding into
  core, so connected authorization probes do not load lab contracts. Expose the
  probe helpers used by conformance labs and guard the core import boundary.
- Move shared client filter parsing out of the legacy scan module and warn when
  callers access deprecated `mcp_audit.cli` scan shims.

### Fixed

- Mark canary `runtime_security` coverage as partial when a saved pin baseline
  is withheld, even if the in-session exercise completes.

### Documentation

- Record the owner-approved 3.0 boundary decisions in
  `docs/3.0-BOUNDARY-PROPOSAL.md`: the Q1 to Q9 outcomes with their conditions,
  `serve` tool reach (D20) and the reserved PyPI names (D21); the corrected
  `scan` to `check` mapping and legacy interceptor rules; v1 pin withholding
  semantics; the keyless pin, Action `args`, import-path, and `serve` default
  breaks; the `watch` exit-code quirk; 2.12 shipped and planned status; and the
  120-day 2.x security window on `release/2.x`. No behavior changes.

### Release boundary details

Release status: approved
Publication decision: GO

MCPAudit 2.12.0 is a backward-compatible release for `check`/`scan` parity,
explicit fleet connections, migration notices and import boundaries, partial
pin coverage, capability-selected CI grammar, and commit-bound release
verification. This document authorizes the exact release-state source for
review and publication gating; tag, GitHub Release, PyPI, MCP Registry,
runtime, deployment, adoption, and user-acceptance claims still require their
own live readbacks.

Release metadata, the Registry descriptor, Action examples, pre-commit example,
and `docs/release-state.json` identify 2.12.0. Until publication completes,
those source references are proposed release identities rather than proof that
any public artifact or Registry entry exists. Retain `mcp-audits==2.11.0` as the
rollback pin and verify installed command identity after rollback.

## [2.11.0] - 2026-10-12

### Upgrade notes

- Reading a legacy v1 pin emits `pin_schema_outdated` with a
  `mcp-audit pin --refresh SERVER --apply` migration hint. Preview with
  `mcp-audit pin --refresh SERVER`, review the proposed changes, then apply.
  These commands can start the selected configured server. v1 support is
  scheduled for removal in 3.0; see [Pinning](docs/guides/pinning.md).
- Connected large-fleet CLI scans can emit the additive `worker_process_failed`
  scan warning when worker results are missing. Consumers must tolerate the new
  warning code; failed worker audits do not establish completed checks.
- Argv elements whose secret value would otherwise stay partly visible (an
  escape-supplied or fullwidth delimiter, a URL prefix, or a value tail the
  free-text redactor does not cover) are withheld whole. A plain
  `--token=value` still shows its label with the value redacted. Expect
  more `<redacted>` markers in those rare cases; flag names are NFKC-normalized
  before flag/value pairing, and detection also reads ESC ESC as a terminal does.
- Long, terminated OSC 8 hyperlinks now retain their redacted URL instead of
  being withheld wholesale. The URI uses URL redaction and the link text uses
  free-text detection. Malformed frames retain the conservative fallback.

### Known issues

- See [Known issues](docs/known-issues.md) for remaining redaction edges,
  worker-crash cleanup limits, schema-check coverage, and legacy v1 pins.

### Security

- Parse terminated OSC 8 hyperlinks structurally during report redaction:
  redact URI credentials as typed URLs and detect link text without escape
  framing, preserving long plain links. Keep the conservative fallback for
  malformed frames and other escapes longer than 64 printable characters.

- Withhold whole argv elements when an inline secret assignment exposed by an
  alternate reading would otherwise leave part of its value visible, including URL-prefixed readings and multi-word values after
  escape-supplied delimiters; preserve following flags when an ordinary option's
  inline value is a secret label such as `--format=token`;
  pair normalized secret flags such as `--＝password` with their next argument.
  Withhold URL-prefixed argv elements whose raw secret assignment carries a
  multi-word value (`https://host/--password=one two secret`,
  `https://host/mcp?password=one two secret`), and decide flag pairing by the
  flag name alone, so an option whose inline value contains a secret label and
  composes under NFKC (`--format=token` plus combining characters) no longer
  hides itself or the next flag from reports, pins and provenance drift.
  Argv detection also reads ESC ESC as a terminal does (restarting the
  sequence) and treats `&`, `;`, `,` and `|` inside an element like whitespace,
  so `--password ESC ESC ]=one two secret BEL` and
  `https://host/mcp?password=one&two&secret` are withheld whole; an escape
  payload before the cut delimiter that holds a value withholds the element.
  Keep existing ESC ESC control-stripping semantics because restarting at the
  second ESC adds withholding for benign long OSC payloads.

- Avoid duplicate escape suffix construction and per-character ASCII
  normalization in redaction views. Add a full-field 1 MiB mixed CSI/OSC/ESC
  hostile performance case and deterministic linear-work regression tests.

### Added

- Add the `worker_process_failed` scan warning code for missing large-fleet
  worker results, with explicit failed audits rather than silent omissions.

### Changed

- Warn on legacy v1 pin reads with a `pin --refresh SERVER` migration hint;
  `pin --status` includes the warning in terminal and JSON output, with server
  names rendered literally in terminal warnings. v1 pin support is deprecated
  and planned for removal in 3.0.

- Keep release supply tests aligned with the candidate or published version selected by release state.

### Performance

- Shard the per-server stage of connected CLI scans of fleets larger than 256
  servers across up to eight spawn workers on supported POSIX hosts, keeping fleet checks and report
  finalization in the parent and enforcing the scan-wide connection limit.
  Stateful pin, canary, LLM and package-verification modes retain the existing
  single-process path, as do `--skip-connect` scans and library callers.
  Missing worker results produce explicit failed audits
  and an additive `worker_process_failed` warning.

- Reduce config-only report redaction overhead with a conservative printable-ASCII
  argv shortcut, pass-local argv memoization, and typed copies of validated report
  models. Avoid repeated empty-metadata analysis, coverage model construction,
  config tagging copies, and JSON conversions. Preserve credential redaction,
  report formatting, and performance thresholds.

- Reuse short keyword match results within each server's permission-analysis
  batch, and stream JSON report audits from the shared redacted snapshot.
  Preserve finding semantics, report fields, and JSON formatting.

### Fixed

- Follow local `$ref`, `allOf`, `anyOf`, and `oneOf` in static schema header
  type and per-property checks, with bounded depth and work. Preserve incomplete
  metadata coverage for unresolved, malformed, cyclic, or exhausted branches.
  Retain known header-type violations when an unrelated alternative is unresolved.

### Documentation

- Propose the 3.0 boundary for owner sign-off in `docs/3.0-BOUNDARY-PROPOSAL.md`:
  the core, labs, and Proof Before Action package split, `scan` becoming an
  alias of `check`, removal of `monitor`, `_run_scan_core`, and v1 pins, the
  user-facing breaking changes, and the 2.x deprecation timeline. No behavior
  changes.

### Tests

- Add a regression test requiring publish workflows to disable `setup-uv`
  caching and omit `actions/cache`; document the false-positive dispositions
  for code-scanning alerts #42, #43, #44, and #47 in the release checklist.

- Complete the calibrated performance gate with 100,000 config-only servers,
  a 1 MiB description under `--ssrf-check`, and hostile-server wall bounds with
  zero leftover processes or groups in every profile.

- Include the failed process-group teardown assertion and `ps -g` output in
  transport hygiene test failures.

### Release boundary details

Release status: approved
Publication decision: GO

MCPAudit 2.11.0 is a backward-compatible release for structural argv and OSC 8
redaction, large-fleet scan and report performance, legacy v1 pin migration
warnings, and bounded local schema-header traversal. This document authorizes
the exact release-state source for review and publication gating; tag, GitHub
Release, PyPI, MCP Registry, runtime, deployment, adoption, and user-acceptance
claims still require their own live readbacks.

Release metadata, the Registry descriptor, Action examples, pre-commit example,
and `docs/release-state.json` identify 2.11.0. Until publication completes,
those source references are proposed release identities rather than proof that
any public artifact or Registry entry exists. Retain `mcp-audits==2.10.1` as the
rollback pin and verify installed command identity after rollback.

## [2.10.1] - 2026-10-11

### Security

- Recognize a secret label, flag dash, or delimiter that an escape sequence
  consumed (a CSI or C1 final byte, parameter or intermediate bytes, an OSC
  payload, or the byte after a bare ESC) in free text, URL paths, argv flags,
  schema property names and defaults, JSON keys, and pin snapshots. Every
  token is detected in each reading of its removed runs, at linear cost;
  ordinary colored text is unchanged. Text with escape sequences too long or
  too numerous to enumerate is withheld rather than guessed.
- Redact token-only URL userinfo separated from its `@` by spaces, tabs, or
  Unicode spaces in free text (`https://token @host`). A free-text URL
  authority followed only by spaces and `@` is now withheld.

### Changed

- Tests/CI: calibrate hostile performance time ceilings to the runner using
  median fixture startup/stdio and synthetic report CPU measurements. Preserve
  published case values, RSS and coverage requirements; record calibration in
  every case artifact and support raw runs with `--perf-no-calibration`.

### Fixed

- Reuse one credential-redacted snapshot across legacy scan renderers, retaining
  separate identifier scrubbing for shared artifacts and fresh redaction for
  standalone renderer calls. Encode JSON reports with the native encoder when
  supported, with a compatibility fallback for older cores and lone surrogates.
- Reuse bounded agent-visible tool text across coverage and detector passes,
  match permission keywords once per field across categories, and visit only
  present schema child keywords in the existing traversal order. Detector
  evidence, schema budgets, connection concurrency, and process cleanup are
  unchanged.
- Reduce hostile-fleet scan overhead with standard JSON decoding before the
  JSON5 fallback, ASCII normalization without per-character classification,
  keyword scoring over matched rules, and bounded report-local redaction reuse.
  Redaction reuses its serialized containers without modifying source models.
- Avoid the remaining stdio shutdown grace once the owned process group has
  exited, and reduce per-line deadline tracing overhead while retaining every
  clock check. Connection concurrency, deadlines, and performance budgets are
  unchanged.
- Make direct red-team fixture sampling deterministic so global RNG consumption
  cannot make detector parity classify a randomly gated tool differently.

### Known issues

- See [Known issues](docs/known-issues.md) for the remaining argv
  escape-supplied inline delimiter and fullwidth flag delimiter redaction edges.

### Release boundary details

Release status: approved
Publication decision: GO

MCPAudit 2.10.1 is a backward-compatible patch release for residual
credential-redaction edges, hostile-fleet scan performance, and test/CI
reliability. This document authorizes the exact release-state source for review
and publication gating; tag, GitHub Release, PyPI, MCP Registry, runtime,
deployment, adoption, and user-acceptance claims still require their own live
readbacks.

Release metadata, the Registry descriptor, Action examples, pre-commit example,
and `docs/release-state.json` identify 2.10.1. Until publication completes,
those source references are proposed release identities rather than proof that
any public artifact or Registry entry exists. Retain `mcp-audits==2.10.0` as the
rollback pin and verify installed command identity after rollback.

## [2.10.0] - 2026-10-11

### Upgrade notes

- Reports use structural credential redaction (D10). Expect more `<redacted>`
  markers in report text, including some labels next to terminal controls and
  quoted URLs with queries. Redacted schemas are display evidence, not replacement
  execution schemas; review reports before sharing.
- MCP019 and `--inject-check` now describe instruction-shaped text. The wording
  does not establish malicious intent or change the detector's evidence boundary.
- List-tool MCP responses retain their legacy result in the first text block and
  gain a second warning text block, including when warnings are empty, plus additive
  `structuredContent.warnings`. Consumers must tolerate the extra block and field.
- Signed pin manifests gain a monotonic `sequence` (D11). Existing signed manifests
  without it still verify unless a minimum is required; re-sign after review to
  start at 1. Keep `require.pin_min_sequence` or `--pin-min-sequence` outside the
  pin file for one-shot CI rollback protection. A signed manifest with a missing
  trust store reports `MCP027`; restore the trusted public keys before verification.
- Migrate unsigned v2 pins with `pin --refresh SERVER --apply` after key setup and
  review. The preview is unverified; previously signed entries retain fail-closed
  integrity checks. See [Pinning](docs/guides/pinning.md).
- Independently valid multi-line `WWW-Authenticate` challenges and legal empty
  comma elements now permit authorization metadata review (D12). Ambiguous or
  malformed challenges and exhausted limits still withhold that review.
- The frozen `mcp_audit.cli._run_scan_core` compatibility shim remains available
  through 2.x and is scheduled for removal in 3.0. Library integrations should
  use `mcp_audit.engine.run_scan(ScanOptions(...))`.

### Known issues

- See [Known issues](docs/known-issues.md) for remaining free-text redaction
  edge cases, sequence rollback limits, schema-check coverage, and legacy v1 pins.

### Security

#### Structural credential redaction

- Redact typed reports structurally before terminal, JSON, SARIF, and HTML
  rendering, including argv values, URL components, dynamic dictionary keys,
  schema property names, Unicode-obfuscated credentials, and escaped quotes.
  Detect normalized credentials without publishing normalized text; replace the
  union of raw and mapped spans. Withhold ambiguous boundaries, including
  introduced whitespace and removed escapes, and normalization-sensitive URL
  authorities and malformed URL copies;
  redact dash-prefixed secret values in pins and literals in composed secret
  schemas. Keep control-bearing server stderr lines withheld. Treat bytes
  removed for detection beside a value as part of its raw span, cut inline
  argv secrets just after the raw delimiter, keep values whole across escaped
  and unterminated quotes, and make redaction idempotent. Redact every copied
  server URL as a URL field, so unchanged configs report no URL drift, and
  withhold free-text URLs whose credential component a quote or angle bracket
  cut short. Withhold the token around any removed escape that hides a
  delimiter next to a credential, and treat a non-numeric netloc `:` suffix as
  a URL password even when whitespace separates it from `@`, including after
  a quote or angle bracket cuts the authority.

#### Signed pins and drift baselines

- Signed pin manifests carry a monotonic `sequence`; `require.pin_min_sequence`
  and `--pin-min-sequence` reject older or unauthenticated baselines in CI.

- A signed pin manifest still produces `MCP027` when its separate trust store
  is missing, preventing trust-store deletion from bypassing verification.
  Pin writes also refuse unverified manifests rather than signing their claimed
  sequence, and failed clears preserve the signed manifest.

- Guide unsigned v2 pins through `pin --refresh SERVER --apply` to a fresh signed
  baseline without clearing first; label migration reviews as unverified and
  preserve fail-closed checks for previously signed entries.

### Changed

#### Compatibility and documentation

- Record the two open free-text redaction edge cases and the `pin_min_sequence`
  CI rollback guard in the known-issues list.

- Schedule the frozen `cli._run_scan_core` compatibility shim for removal in
  3.0, retaining the existing 2.x compatibility window.

- Describe `--inject-check` and MCP019 findings in terms of instruction-shaped text.

### Added

- Preview argument-only fixes with `fix SERVER --config FILE` for unpinned
  `npx -y` packages and broad filesystem roots (D15); suggestions are not written
  to disk, and previews are withheld when the server's config location contains
  credential-shaped text.
#### Read-only review and observability

- Add an opt-in `[otel]` library integration exporting redacted reports as
  counts-only report, server, and coverage-check spans, with rule-count events
  and no report hostnames, identifiers, or evidence payloads.

- Add read-only `mcp-audit shadow` review on the public engine with explicit
  configs and pins, opt-in metadata connections, existing drift and pin-integrity
  checks, fleet tool-name collisions, and policy/sequence gates. Verification
  reads existing trust history without updating it; output keeps the existing
  `AuditReport` schema. Compare tool pins only after a successful metadata listing,
  preserving static signature/rollback checks without inferring removed tools from
  unavailable listings. Malformed policy types produce value-free input errors
  before connections. No enforcing proxy is included.

#### Offline labs and opt-in conformance probes

- Share offline lab descriptor reads, strict JSON decoding, and canonical
  serialization mechanics while retaining each lab's limits, errors, aliases,
  and number policy. Verify existing canonical report bytes with fixture digests;
  reject nonstandard JSON constants in session-resume and handle short reads in
  task-time-machine.

- Add opt-in `lab --conformance-probe --url URL` negative MCP header and
  loopback-only Origin probes, with bounded credential-free requests and
  explicit unknown results when conformance evidence is unavailable.

- Extend the offline OAuth transcript lab with an S256 PKCE finding and
  issuer validation for authorization error responses. Validate error-flow
  ordering and contradictory code redemption, keep unrecorded PKCE evidence
  unknown, and include the PKCE finding in the SARIF rule catalog.

#### CI workflow validation

- Lint GitHub Actions workflows on every pull request with a checksum-verified,
  pinned actionlint binary.

### Fixed

- Install `rich` and its hash-pinned dependencies in the ClusterFuzzLite build, which
  structural redaction now imports through terminal-safe text handling.
#### CLI presentation and test collection

- Lead empty-home bare CLI output with the empty state, followed immediately by
  its coverage summary.

- Keep long string parameters out of generated pytest IDs to avoid oversized collection output.

#### Authorization and coverage reporting

- Review authorization metadata for independently valid `WWW-Authenticate` header
  lines and legal empty comma elements. Ambiguous metadata, malformed lines,
  cross-line parameter continuations, and exhausted limits still fail closed.

- Surface project-config connection warnings in every `serve` tool response,
  preserving legacy list results with additive structured warnings and a warning
  text block. Verify their existing SARIF invocation notifications in both profiles.

### Tests

- Guard evidence excerpts and match spans against Unicode lowercase expansion,
  including combined normalization, across tool, prompt, and resource metadata.

- Treat `EPERM` from a process-group probe as "still exists" in transport hygiene tests,
  so macOS reaping races no longer crash the shutdown assertion.

- Reject sub-2-second wall-clock assertions in tests and use input-scaling checks for performance regressions.

- Assemble synthetic access-key fixtures at runtime and verify the pre-commit
  usage comment names the usable public release tag.

### Release boundary details

Release status: approved
Publication decision: GO

MCPAudit 2.10.0 is a backward-compatible release for structural credential
redaction, signed-pin sequence gates, authorization-challenge parsing,
read-only shadow review, optional counts-only OpenTelemetry export, and bounded
lab improvements. This document authorizes the exact release-state source for
review and publication gating; tag, GitHub Release, PyPI, MCP Registry,
runtime, deployment, adoption, and user-acceptance claims still require their
own live readbacks.

Release metadata, the Registry descriptor, Action examples, pre-commit example,
and `docs/release-state.json` identify 2.10.0. Until publication completes,
those source references are proposed release identities rather than proof that
any public artifact or Registry entry exists. Retain `mcp-audits==2.9.0` as the
rollback pin and verify installed command identity after rollback.

## [2.9.0] - 2026-10-10

### Upgrade notes

- Static instruction-text phrase matches are MEDIUM `INSTRUCTION_SHAPED_TEXT`,
  never HIGH on their own. HIGH injection policy gates no longer fail on
  phrases alone (D4); review thresholds if you relied on that behavior.
- Honest `readOnlyHint` tools no longer score `file_read` solely from that hint.
  Missing hints become one per-server FYI, with SARIF `MCP005` at `note`;
  genuine capability rows retain compatibility alert levels (D3).
  See [Scoring migration](docs/SCORING-MIGRATION.md) before comparing scores or alerts.
- New `check`, `inspect`, `demo`, `explain`, and `checkup` commands support
  static review. Bare `mcp-audit` runs a static check; legacy `scan` grammar is
  unchanged. Use explicit connection options when a connected review is intended.
- Project-scope (cwd) configs are discovered but not connected without
  `--connect-project-configs` (D1). Review project commands and endpoints before opting in.
- After `pin keygen` or `pin trust-key --add`, unsigned v2 pins and pin files
  without a signed manifest report `MCP027`. Re-pin with `pin`, use
  `pin rotate-key --resign`, or use `pin --clear SERVER` then re-pin after
  review. Legacy v1 pins warn and their drift baseline is withheld while
  trusted keys exist.
- Stderr lines containing terminal control sequences are withheld from reports
  and `connection_error`; expect a withheld-line marker instead of that evidence.
- Unusual but legal `WWW-Authenticate` shapes, such as Basic and Bearer on
  separate header lines, produce an authorization-probe coverage warning
  instead of a metadata review. Review incomplete coverage before relying on a clean result.
- Account for new rule IDs `MCP044`–`MCP050` (protocol observations),
  `MCP051`–`MCP054` (static schema rules), `MCP027` (pin integrity), and
  `MCPAUTH` rules in downstream filters and policies.

### Known issues

- Credential redaction is pattern-based: a quoted secret flag value containing
  an escaped quote can leak its suffix; a zero-width character inside a
  bearer/basic token can leave its tail. Secret-shaped schema property names
  are not redacted, and terminal output prints tool names without credential
  redaction (terminal controls are still sanitized). A structural redaction
  redesign is planned for 2.10. Review field reports before sharing.
- A fresh CI trust store has no rollback high-water mark until its first
  verification, so restoring a complete older signed pin file in a one-shot
  CI job is not detected. Persist the trust store. Deleting it removes trusted
  keys and signing expectations; expectations are keyed by server name across
  pin files.
- Static schema header checks do not follow every composition form. Unsupported
  or ambiguous cases report incomplete coverage rather than findings.
- Legacy v1 pins do not cover annotation-only changes, title, output schema,
  icons, or metadata. Review `pin --refresh` before upgrading to v2; current
  v2 pins cover these fields, including security-relevant annotation deltas.

### Security

#### Signed pins and drift baselines

- Add Ed25519 signed pin baselines with separate trusted public keys, key
  rotation and retired-key grace, rollback warnings, and HIGH `MCP027`
  findings that skip untrusted baseline comparisons and support
  `fail_on.pin_integrity`. Verification does not require a private key. Persist
  signing expectations separately to reject stripped signatures, print CI keys
  only from verified trust records, refuse writes through failed baselines,
  protect selected pin files from report overwrite, and use them for pin policies.

- Pin tool surfaces with canonical form v2, covering annotations, title, output
  schema, icons and metadata; restore those fields for baseline comparison and
  flag security-relevant annotation changes as HIGH MCP018 deltas. Share the
  compact canonical serializer with canary surfaces. Keep legacy v1 hashes
  active without automatic migration, warn about uncovered fields and label
  them in refresh previews before an explicit upgrade.

- Fail closed for signed pins the trust store expects: a deleted, renamed,
  emptied, unparseable, or substituted entry or pin file now yields HIGH
  `MCP027`. Failed verification no longer satisfies `require.pins`, and enabled
  baseline-comparison gates fail instead of passing on a withheld baseline,
  which is reported as `pin_baseline_withheld` rather than as a legacy pin.
  Signing expectations are written only after the pin write succeeds, and
  `pin --clear` removes the expectation as the explicit recovery path. Example CI
  policies enable `fail_on.pin_integrity`.

- Treat an unsigned v2 pin as tampered (HIGH `MCP027`) whenever the trust store
  holds a usable trusted key, so public-key-only CI rejects fully stripped
  signatures; refuse unsigned v2 writes in that state while legacy v1 pins keep
  warning. Advance the rollback high-water `pinned_at` on every successful signed
  write so restoring an older signed pin warns `pin_rolled_back`. Suppress legacy
  refresh guidance for rejected entries, bound retired-key grace to 0-3650 days,
  and treat invalid persisted grace as an untrusted signer instead of crashing.

- Re-sign signed and mixed v1/v2 entries during key rotation and re-signing so
  they do not expire with the retired key. Withhold unsigned legacy v1 baselines
  from comparisons while a key is trusted (`pin_baseline_withheld`, also for
  `pin_check` and `canary_check`) without raising `MCP027`, and report rollback
  even when the trust-store high-water update fails.

- Show the full `pin --refresh` comparison against a withheld legacy v1 baseline,
  labeled as unverified, instead of reporting a clean match; add additive
  `baseline_verified`/`baseline_note` refresh JSON fields and `verification`/
  `baseline_usable` status fields with a terminal Verification column.

- Sign a document-level pin manifest of signed servers and their entry digests
  on every signed write, re-sign, rotation and clear. While a key is trusted, a
  missing or invalid manifest, a deleted or renamed listed entry, or a spliced
  signed entry is `MCP027`, closing deletion in public-key-only CI. A trusted
  mixed v1/v2 entry now keeps its signed v2 rows as the canary baseline.

#### Project connections and metadata evidence

- Discover and report project-scope MCP configs without spawning their commands
  or contacting their endpoints by default. `scan` and `watch` require
  `--connect-project-configs` to connect them; `pin` (including refresh) and
  `serve` tools also skip them. Workstation configs retain their connection
  default, and the Action and pre-commit hook remain config-only by default.
  Reports add `audits[].server.scope` and a `project_config_not_connected`
  warning with the shell-quoted command and arguments (credentials redacted),
  or the skipped remote endpoint.

- Preserve keyword capability evidence even when served annotations claim
  read-only, non-destructive or closed-world behavior. Report explicit
  declaration/evidence contradictions at MEDIUM-or-better keyword confidence
  as MCP043 (`annotation_contradiction`), HIGH for destructive evidence and
  MEDIUM otherwise, in additive JSON findings, SARIF and permission policy
  gates. Canary eligibility retains its served-annotation veto.

- Share NFKC, invisible-codepoint stripping and curated confusable folding
  across static injection, runtime text and tool-name shadowing checks. Report
  MEDIUM `OBFUSCATED_METADATA` for invisible classes or mixed-script confusables
  with field pointers; preserve raw source evidence and display invisible characters
  as codepoint markers in evidence, terminal, HTML and SARIF messages. Anchor
  bounded evidence redacted before display to the detected phrase or gated anomaly so stripped context and
  benign non-Latin prefixes cannot displace it, including normalized HTML-comment
  delimiters after long benign prefixes.

- Report static phrase matches as experimental MEDIUM with pattern and field
  evidence, retain concrete secret targets for "Fix now" summaries, and flag
  high-entropy metadata runs at LOW without decoding them.
  Withhold phrase excerpts after full-field credential redaction, preserve
  instruction evidence in the MCP findings endpoint, restore override phrase
  coverage, and align the synthetic sandbox with the MEDIUM heuristic tier.
  Build metadata evidence with a shared full-field redaction helper that maps
  match offsets before slicing and rendering invisible codepoints, including
  obfuscation, hidden-directive, schema, SSRF, and escalation evidence.
  Withhold field evidence when normalization exposes a credential label missed
  by raw redaction; apply the same protection to serialized metadata. Use
  original-string case-insensitive offsets and clamp evidence spans to prevent
  length-changing lowercase text from aborting a server scan.

#### Bounded transport and process hygiene

- Terminate stdio process groups even after their leader exits, fail immediately
  on transport parse errors with a safe protocol reason, and include a bounded,
  redacted stderr tail in connection errors. Cap HTTP response bodies before
  buffering, cancel the session even when SDK SSE handlers swallow body-limit
  errors, and withhold stderr lines containing terminal controls before redacting
  credential anchors.
  Apply the remaining per-server wall clock to Python analysis while retaining
  completed permission analysis when optional verification I/O exceeds it.
  Report shortened listing text only as `surface_truncated`, without incorrectly
  claiming the complete item inventory could not be listed.

- Bound stdio frames with a linear bytearray reader (16 MiB default), share a
  64 MiB serialized-byte budget across listing pages and surfaces, and cap
  retained per-item text at 256 KiB with `surface_truncated` and partial
  coverage. Keep the SDK reader behind `--sdk-stdio-fallback` for compatibility;
  the fallback disables the frame cap but retains listing limits.

- Exclude home dotfiles and additional credential directories from launch-artifact
  hashing, including existing pin baselines and resolved targets; report partial
  comparison coverage without exposing excluded hashes. Apply archive-equivalent
  size and entry limits to skillscan directories,
  install transport log redaction once for debug CLI runs, and write serve installs
  atomically while preserving config symlinks and updating their targets. Describe
  `--timeout` as a per-server session budget.

#### Supply-chain and publication hygiene

- Restrict publication to exactly the versioned wheel and sdist, reject extras
  and symlinks, and bind their SHA-256 values to an approved release manifest
  recording source and workflow revisions. Recheck disposable consumer copies
  after installation and recheck the retained candidates before publication.

- Assert the exact Registry descriptor before OIDC login and on readback; bind
  non-yanked PyPI filenames and hashes to the approved manifest. Share a main-only,
  named-reviewer environment check across both publishers, disable release caches,
  and add a publication dry-run mode without OIDC authority.

- Bind the Action's default install to its own package version and install the
  checkout's local wheel in self-audit. Raise the AnyIO floor to `>=4.14.2` and
  include Actions in CodeQL analysis.

- Check locked dependency advisories with a bounded OSV query and explicit
  unavailable-feed failures. Saved-response tests verify failures and coverage;
  absence of OSV matches does not replace direct dependency security floors.

### Changed

#### Scoring and session budgets

- Stop scoring read-only declarations as file access and absent tool hints as
  destructive/network capabilities. Consolidate missing hints into one
  per-server `annotations_missing` FYI (SARIF `MCP005` note), retaining genuine
  capability rule IDs, fingerprints, and alert levels with operator overrides
  applied to legacy annotation contributions, including declared-confidence
  warnings for retained schema-only file evidence. Keep canary keyword vetoes
  non-contextual; recognize literal URLs, IPv4 addresses, and email destinations
  as outbound context. Require context for
  ambiguous set/add/commit/reply/forward/export and open/list/describe keywords;
  promote all six precision-corpus regressions and raise precision floors to 100%.

- Limit simultaneous server sessions to 32 by default, configurable with
  `--max-concurrency`; clarify that `--timeout` is a per-session budget and
  excludes time waiting for a connection slot.

- Retain independent static/runtime instruction phrase rules; vocabulary
  unification remains deferred. The structural redaction redesign is planned
  for 2.10.

#### Internal organization and documentation

- Extract per-scan state, ordered server analysis and fleet finalization from
  the scan entry point, and separate scan output/policy and pin CLI adapters.
  Preserve scan behavior and report bytes with normalized fixture parity checks.

- Restructure the README and user documentation around the static quickstart,
  move experimental labs and maintainer/history material into dedicated
  directories, and consolidate versioned release-boundary notes here.

### Added

#### Static review commands and finding guidance

- Add static-by-default `check`, bare-command configuration review, source
  inventory with `inspect`, and a bundled config-only `demo`. Explicit configs
  select only that file unless discovery is requested; connections require one
  unambiguous client/scope/name identity. New JSON stdout and named artifact
  options leave the legacy `scan` grammar and reports unchanged.

- Align the additive `check`, `checkup`, and `inspect` surface with repeated
  `--client` filters (hyphen or underscore spellings), JSON stdout/file output,
  and recovery details for operational errors. Preserve legacy `scan --json`
  path semantics. Identify post-scan and artifact-write failures by operation;
  include recovery details for artifact validation errors while retaining exit 2.

- Add a lazy CLI command registry with `lab <topic>`, `safeforge preinstall|run`,
  `skills scan`, and `baseline pin` families. Keep old spellings as hidden 2.x
  aliases; completion and `--help-all` list every registered path. Hide and
  deprecate `monitor` for removal in 3.0. Share the offline artifact writer without
  importing Agent UI, and move the PostgreSQL exemplar and tests to `research/`
  outside the wheel.

- Add offline `explain` and a generated finding reference with plain-English
  consequences, initial repair estimates, confidence limits and reference links.
  Show config paths and explicit-file source labels in finding explanations;
  align redacted metadata excerpts to word boundaries and mark the actual match
  using additive display offsets without changing plain JSON evidence.
  Scrub escaped config pointer identifiers in `--redact` reports and bound
  Unicode evidence after control-character rendering while preserving match offsets.
  Ensure whitespace-only context is trimmed so metadata excerpt budgeting cannot stall scans.

#### Summary reports, share cards, and visible exceptions

- Lead terminal reviews with a coverage-qualified Preview or finding-class grade,
  visible totals and up to three manual action cards. `--details` retains the
  legacy tables; `--color auto|always|never` and `NO_COLOR` control presentation.
  Add `ux_summary.grade` and its reach-and-hygiene caveat to report JSON without
  changing numeric risk scores or the schema version. Explicit-file finding and
  scan-warning cards retain client-not-asserted attribution.

- Present offline HTML reports with a coverage-qualified grade or Preview,
  deduplicated actions, collapsed server summaries and a full audit log.
  Add presentation-only JSON `ux_summary.grade` and a stored `review_summary`
  without changing risk scores. Compute all grouped actions, counts, grades and
  review estimates once before credential or identifier redaction; retain the
  snapshot through repeated redaction and JSON reloads.
  Hide the hostname by default in HTML; `check/scan --show-host` includes it.
  Preserve distinct server and config-health actions and grades in HTML, terminal
  summaries and JSON with `scan --redact`,
  including either `--show-host` setting. Retain distinct policy violations and targets
  while grouping policy advice per affected server identity.
  Improve mobile table scrolling, muted-text contrast and dark-mode colors.

- Add local `checkup` / `scan --card FILE` HTML checkup cards with a 1200×630
  counts-only crop, coverage-qualified grade or Preview, date, four vitals and
  a Markdown sticker. Reuse the existing finding-class rubric and caveat without
  changing scores or JSON fields. Server names require `--names`; optional
  `--previous FILE` compares matching earlier local reports without uploading
  content or keeping automatic history.

- Add reasoned, optionally expiring `ignore:` finding exceptions and one-run
  `--ignore` / `--ignore-reason` options to `scan` and `check`. Keep original
  evidence and scores, list exception counts and reasons beside terminal coverage,
  and add `suppressed[]` to JSON. Policies can forbid exceptions with
  `allow_ignores: false`; coverage failures remain active and HIGH one-run
  exceptions require a reason. Exact injection selectors fall back to the tool
  name when the optional target name is unset or empty.

#### Coverage and bounded canary observations

- Record per-check completion and reasons in additive report coverage, with
  terminal and HTML coverage summaries, SARIF invocation notifications and
  run properties, and an opt-in `fail_on.coverage` policy gate. Legacy reports
  retain unknown coverage. The extended SARIF profile includes stable
  configuration-health rule IDs.
  Apply bounded-text coverage loss to permissions, capabilities and dependent detectors,
  recognize empty tool pin baselines, and retain project connection warnings
  in SARIF notifications, full-report, findings and single-server MCP results.
  Preserve the high-risk tool's legacy JSON list; its description directs
  callers to full-report and findings tools for coverage warnings.
  Require execution evidence for completion, mark discovery parse failures
  as partial coverage, and account for applicable and verified package references.
  Preserve source configuration locations in extended SARIF, including parse failures.

- Probe two client identities by default for opt-in stdio canaries, with
  `--canary-identities 1` to disable and `2` to opt in on HTTP/SSE. Identity-conditioned
  surfaces produce HIGH `IDENTITY_CONDITIONED_SURFACE` findings without extra tool
  calls. Existing v2 tool pins also detect drift at call zero. Invalid or incomplete
  v2 tool snapshots warn with `pin_baseline_corrupted` and fall back to the
  in-session canary baseline without preventing the connection.

#### Protocol, authorization, and static schema rules

- Record connected protocol versions, discover evidence, extension identifiers,
  session-ID presence (never its value), raw cache hints and complete tool order.
  Add low protocol advisories for legacy HTTP, minted sessions, deprecated logging,
  missing/inconsistent cache hints, invalid TTLs and observed order changes.
  Label modern tool-surface session drift as a SEP-2567 protocol requirement;
  keep unavailable evidence separate from findings and retain partial coverage
  when the SDK rejects cache metadata.

- Add one credential-free HTTP `server/discover` probe to eligible connected
  scans, retaining redacted challenge parameters, status, session-ID presence,
  and JSON-RPC error code even when the SDK connection fails. Review public
  authorization metadata with bounded, address-pinned, credential-free HTTPS
  GETs and authorization rules A1–A7 and A12. Update authorization lab profiles
  to the final 2026-07-28 profile while accepting legacy inputs and reordered
  supported reference sets. Reserve SDK enumeration time and retain partial
  probe evidence on timeout. Parse `WWW-Authenticate` with an RFC 9110
  challenge tokenizer that decodes quoted-pairs once and fails closed: repeated
  field lines, empty elements, unattributable, duplicate, or non-Bearer
  `resource_metadata` parameters, malformed syntax, and exhausted header,
  challenge, or parameter limits warn `challenge_parse_incomplete` and skip
  metadata review instead of substituting well-known metadata. Project
  incomplete probe coverage into scan warnings, terminal/HTML grading, and SARIF
  notifications while preserving successful SDK enumeration. `--skip-connect`
  disables the probe; `--config-only` alone does not.

- Add static tool-schema findings for `x-mcp-header` declarations, credential parameters mirrored to headers, external `$ref` values, and icon source schemes/origins. These checks inspect served metadata only and never fetch schemas or icons. Traverse schema-bearing branches rather than instance payloads, validate null header declarations, and report exhausted traversal budgets as partial metadata coverage. Resolve local anchors and percent-encoded JSON Pointers; report unresolved local references as incomplete instead of asserting unreachable headers.

### Fixed

#### Release workflows

- Remove an invalid `cache-mode` job key from the PyPI and MCP Registry publish
  workflows; caching stays disabled through `setup-uv` `enable-cache: false`.

#### Configuration discovery and artifact destinations

- Classify absent client config candidates before opening them in static review;
  missing files produce no config-health finding or partial coverage. Retain
  redacted config diagnostic reasons in summaries, including null project entries,
  while preserving the connection block for malformed configs.

- Recognize VS Code server maps in explicit configs and parse both VS Code
  files as JSONC. Report malformed entries and duplicate keys, reject
  non-regular config paths before reading, accept UTF-8 BOMs, and distinguish
  empty server maps from empty, unsupported, and unreadable config files.
  Preserve parsing diagnostics in in-memory scan coverage and reject project
  containers without a supported server map. Treat discovered general VS Code
  and Claude settings without MCP sections as zero entries, allowing unrelated
  valid servers to be selected while retaining malformed-config diagnostics.
  Normalize selected project dot components without resolving symlinks, and
  retain malformed null project entries as diagnostics that block connections.
  Reject report destinations that alias config or policy inputs, scan overrides,
  or another artifact, including symlinks and hard links, before any artifact
  is written.

- Share MCP server entry parsing across the five config discoverers so Cursor,
  Windsurf, and Claude Desktop recognize HTTP and deprecated SSE transports
  while retaining header key names only.

#### Bounded metadata analysis and regression coverage

- Scan bounded agent-visible tool text, including annotation titles and all
  input-schema string leaves, for instruction-shaped text and permission
  keywords. Preserve matched field paths and report incomplete text coverage.

- Retain prompt argument descriptions and required flags in additive metadata,
  scan their text, and name required arguments in canary skip warnings.

- Normalize permission-detector fields once and scan category keywords with
  overlapping matches that preserve scores and evidence order. Bound detector
  text to 256 KiB per field and report `description_truncated` coverage warnings.

- Tokenize SSRF identifiers in linear time and bound fetch-verb text inspection.

- Mark incomplete metadata listings, including pagination floods, as partial
  connections rather than clean connected rows with zero tools.

- Infer capabilities from nested input-schema property names using the bounded
  SSRF schema walker. Property names retain weight 1 and the HIGH confidence
  threshold remains 6; evidence includes matching schema paths. Nested
  `upload_url` and `shell_command` gains now produce HIGH MCP018 escalation.
  Report incomplete property traversal with sanitized reason codes and partial
  permission, trifecta, and escalation coverage, including pinned schemas used
  for escalation comparison.
  The offline examples golden comparison against the pre-change analyzer has
  no fleet-wide permission finding count change: 12 → 12 across 9 public-config
  servers, 7 → 7 across 5 sandbox-config servers, and 22 → 22 across 13 stored
  tool surfaces in the sandbox manifest and synthetic enforcement report.
  Config runs use config-only/skip-connect with no overrides; stored metadata
  is replayed locally without launching servers. These fixtures contain no
  nested property-name capability gains; the nested regression fixture covers
  the added detection.

- Update signed-pin regression connector doubles for bounded transport options,
  and retain the required unsigned-pin warning alongside integrity-exclusion
  warnings in integration assertions.

### Release boundary details

Release status: approved
Publication decision: GO

MCPAudit 2.9.0 is a backward-compatible release for static review commands,
summary reports, structural metadata signals, signed pins, protocol/schema/
authorization rules, and bounded transport. This document authorizes the exact
release-state source for review and publication gating; tag, GitHub Release,
PyPI, MCP Registry, runtime, deployment, adoption, and user-acceptance claims
still require their own live readbacks.

Release metadata, the Registry descriptor, Action examples, pre-commit example,
and `docs/release-state.json` identify 2.9.0. Until publication completes, those
source references are proposed release identities rather than proof that any
public artifact or Registry entry exists. Retain `mcp-audits==2.8.1` as the
rollback pin and verify installed command identity after rollback.

## [2.8.1] - 2026-10-06

### Security

- Centralize credential redaction for terminal, JSON, SARIF, HTML, and MCP
  tool outputs and the config-only dictionary API, even with `redact=False`.
  Cover whole inline argv values, quoted secret assignments, secret dictionary
  values and schema literals, URL-valued secrets, and common token shapes.
  Redact complete userinfo, secret-named path values, query values and fragments
  in any `scheme://` URL while preserving unredacted endpoint drift. Query-value
  and fragment changes remain invisible to provenance comparisons.
  Redact pin tool snapshots without changing raw schema hashes, and pin launch
  arguments and URLs by default; compare redacted escalation and provenance baselines,
  including legacy raw pins, so secret rotation stays silent while gained flags
  remain detectable. Preserve tokenizer and session-name labels.
  `pin --no-redact-args` explicitly stores raw arguments, including secrets.

### Fixed

- Use singular labels for one server/client or high-risk server, show zero
  high-risk servers in green, cap the terminal server table at 200 rows, and
  announce each JSON, SARIF, or HTML artifact after it is written.
- Summarize nested connection and analysis exception groups with redacted leaf
  causes, bound leaf messages before linear-time URL redaction, withhold entire
  redirect targets in connection errors and transport diagnostics, and keep
  canary listing/get warnings limited to exception types. Report a tools-listing
  failure accurately when a canary stops, and sort report warnings by affected
  server, code, and message. Audits retain configuration order; per-server drift
  findings retain observed scan/session order.
  Redact credentials before identifier aliases replace secret flag names, and
  scrub nested URL credentials and whole secret URL values within URL paths.
- Render untrusted terminal text literally and remove terminal control sequences
  from terminal and HTML output. Capture stdio server stderr in a bounded 4 KiB
  tail instead of inheriting the terminal; sanitized, redacted tails are available
  only in debug logging, with cleanup on completion, timeout, and cancellation.
  Discard the leading partial record from truncated tails so truncation cannot
  remove credential prefixes and bypass redaction.
- Keep large result-injection parametrization ids compact so pytest collection
  and progress output do not duplicate megabyte-sized input strings. CI installs
  PostgreSQL 16 server binaries without a service container, checks pytest
  summaries, requires all ProofOS PostgreSQL cases to run without
  skips by selecting their JUnit testcase classnames rather than the shared
  pytest suite name, and reports branch coverage.

### Changed

- Put the zero-touch scan first in the README quick start and describe
  instruction-shaped text checks as pattern-based heuristics.
- Present `mcp-audit` and the installed package version as the explicit MCP
  client identity for stdio, Streamable HTTP, and SSE scan sessions.

### Added

- Add regression tests for canary eligibility, operator safe-tool marks, error
  results, pagination and rotation, command-artifact integrity boundaries, and
  pin/session drift details and hashes using synthetic fixtures and temporary pins.
- Add table-driven contracts for permission keywords and static and runtime injection rule vocabularies.
- Added the synthetic red-team evasion corpus as a parametrized pytest suite,
  with strict expected-failure cases tracking planned detector gaps.
- Add canary client identity, elapsed seconds, call budget, and stable
  `not_excluded` limitations to JSON; show bounded coverage in terminal, HTML,
  and SARIF invocation properties, including clean exercises.
- Isolated hostile stdio fixtures and an opt-in `perf` regression gate for
  500 servers, large descriptions, oversized frames, and orphan children.
  Nightly and on-demand CI retains wall/RSS/process measurements; cumulative
  target profiles support the planned detector and transport fixes. Document
  connected-scan threats and the baseline's known orphan allowance.
  Require both server records and the child record for orphan-cleanup coverage,
  and analyzer invocation/tool coverage plus expected description findings.

- Count explicit benign-tool false positives in validation precision and F1;
  gate precision per category, parametrize fixtures by server, and track the six
  known keyword false positives with strict xfails pending P2-1 tuning.
- Pin scorer weights, confidence multipliers, and caps with literal golden values;
  cover policy gate defaults, branches, boundaries, and invalid policy errors.

### Known issues

- `scan`, `pin`, `watch`, and the `serve` tools connect to servers declared in
  the current directory's `.mcp.json` and `.vscode/mcp.json`. In a checkout you
  do not trust, add `--skip-connect` to `scan` and `watch`, and do not run `pin`
  or launch `serve` there (they have no connection-free mode).
- Annotation-only changes are not detected by `--pin-check` or
  `--escalation-check`. Pins hash tool name, description, and input schema;
  the runtime canary does compare annotations within a session.
- Remote (`url`) servers in Cursor, Windsurf, and Claude Desktop configs are
  reported as stdio servers with a missing command.
- `monitor` cannot proxy a real MCP stdio server and will be deprecated in 2.9.0.
- Credential redaction can leak the remainder of a quoted secret value that
  contains an escaped quote (for example `--password \"abc\\\"rest\"`); a
  structural redesign is planned for 2.9.0. Review field reports before sharing.

### Release boundary details

Release status: approved
Publication decision: GO

MCPAudit 2.8.1 is a backward-compatible patch release for terminal safety,
redaction v2, clearer failure and canary coverage reports, and the test/CI
foundation described below. This document authorizes the exact release-state
source for review and publication gating; tag, GitHub Release, PyPI, MCP
Registry, runtime, deployment, adoption, and user-acceptance claims still
require their own live readbacks.

#### Included capability groups

- Terminal-safe output renders untrusted Rich markup literally and removes
  control sequences from terminal and HTML text. Server stderr is captured in
  a bounded 4 KiB tail, sanitized and redacted for debug logging only, with
  cleanup on completion, timeout, and cancellation. Truncated tails discard
  their leading partial record to preserve credential-redaction boundaries.
- Honest failure messages summarize nested connection and analysis exception
  groups with bounded, redacted leaf causes, withhold redirect targets, and
  accurately report canary tools-listing failures. Report warnings have stable
  server/code/message order; audits retain configuration order and per-server
  drift findings retain observed scan/session order.
- The canary reports client identity, elapsed seconds, call budget, and stable
  `not_excluded` limitations in JSON, with bounded coverage also shown in
  terminal, HTML, and SARIF invocation properties, including clean exercises.
  Stdio, Streamable HTTP, and SSE sessions present explicit
  `clientInfo` name `mcp-audit` and the installed version (`mcp-audit/<version>`).
- Redaction v2 uses a single report entry point, `AuditReport.redacted()`, for
  terminal, JSON, SARIF, HTML, MCP tool outputs, and the config-only dictionary
  API, even with `redact=False`. It covers secret flag/value pairs, inline argv
  values, quoted assignments, secret dictionary values and schema literals,
  common token shapes, and URL userinfo, secret-named paths, query values, and
  fragments. Redacted pins retain raw schema hashes; redacted escalation and
  provenance comparisons include legacy raw pins so secret rotation stays
  silent while gained flags remain detectable. Query-value and fragment changes
  remain invisible to provenance comparisons. `pin --no-redact-args` explicitly
  stores raw arguments, including secrets. Redaction remains best-effort; see
  Known issues before sharing a report.
- The README leads with the zero-touch scan and describes instruction-shaped
  text checks as pattern-based heuristics. Terminal quick wins include singular
  labels, green zero-high-risk summaries, a 200-row server table cap, and
  announcements after JSON, SARIF, or HTML artifacts are written.
- The test/CI foundation includes the synthetic red-team corpus with strict
  expected failures for planned detector gaps, permission and injection rule
  tables, policy/scoring golden tables, fixture-backed canary and pin/integrity
  regressions, and per-category precision gates counting benign false positives.
  Isolated hostile-server/performance fixtures cover 500 servers, large
  descriptions, oversized frames, and orphan children; nightly/on-demand CI
  retains wall/RSS/process measurements with cumulative target profiles and a
  documented baseline orphan allowance. Coverage requires server and child
  records plus analyzer/tool invocation and expected description findings.
  Compact parametrization IDs avoid megabyte-sized pytest output; CI installs
  PostgreSQL 16 binaries without a service container, requires the ProofOS
  PostgreSQL cases to run without skips using JUnit testcase classnames, checks
  pytest summaries, and reports branch coverage.

#### Previously in 2.8.0

2.8.0 introduced the opt-in, bounded runtime rug-pull canary: same-session
surface drift is HIGH, while runtime result and prompt-body injection checks
are experimental MEDIUM heuristics. It preserved served-but-unadvertised
surfaces, routed explicit legacy SSE configurations through SSE, made
`check_server` require a unique exact-name match, and migrated to MCP SDK 2
with the supported range `mcp>=2.2.0,<3.0`.

#### Compatibility and package identity

- The distribution remains `mcp-audits`.
- Installed commands remain `mcp-audit`, `mcp-audits`, and
  `proof-before-action`.
- Python 3.11, 3.12, and 3.13 remain supported.
- The supported MCP dependency remains `mcp>=2.2.0,<3.0`.
- Canary coverage fields are additive; no stable 2.x audit-report or SARIF
  field or rule identifier is removed or renamed. `schema_version` is unchanged.

#### Known issues

- `scan`, `pin`, `watch`, and the `serve` tools connect to servers declared in
  the current directory's `.mcp.json` and `.vscode/mcp.json`. In a checkout you
  do not trust, add `--skip-connect` to `scan` and `watch`, and do not run `pin`
  or launch `serve` there (they have no connection-free mode).
- Annotation-only changes are not detected by `--pin-check` or
  `--escalation-check`. Pins hash tool name, description, and input schema;
  the runtime canary does compare annotations within a session.
- Remote (`url`) servers in Cursor, Windsurf, and Claude Desktop configs are
  reported as stdio servers with a missing command.
- `monitor` cannot proxy a real MCP stdio server and will be deprecated in 2.9.0.
- Credential redaction can leak the remainder of a quoted secret value that
  contains an escaped quote (for example `--password \"abc\\\"rest\"`); a
  structural redesign is planned for 2.9.0. Review field reports before sharing.

#### Public-surface boundary

Release metadata, the Registry descriptor, Action examples, pre-commit example,
and `docs/release-state.json` identify 2.8.1. Until publication completes, those
source references are proposed release identities rather than proof that any
public artifact or Registry entry exists. PyPI and the official MCP Registry were
both at 2.8.0 on the last pre-release readback on 2026-10-06. Every public claim
must advance only after exact external readback.

#### Rollback

Retain `mcp-audits==2.8.0` as the package rollback pin. If rollback is required,
install that exact version and verify the resolved package and command identity.
Preserve evidence with its exact producer version and source revision.

#### Claim ceiling

Release-state source can prove repository consistency and bounded local or CI
verification only. It cannot by itself prove a tag, published artifact, Registry
entry, installed runtime, configured invocation, production use, downstream
adoption, interoperability, or human effectiveness. Missing, stale, masked, or
unverifiable external evidence remains `UNKNOWN`. A clean canary describes
only its bounded in-session exercise, not the safety of a server in later
sessions.

## [2.8.0] - 2026-10-06

### Added

- Opt-in runtime rug-pull canary (`scan --canary-check`, explicit
  `--config FILE --config-only` scope only). It captures an in-memory surface
  baseline, calls up to `--canary-calls` (default 5, 1-100 per server)
  safe-probe-eligible tools with empty arguments in the same session, and
  re-lists tools, prompts, and resources after every call. Mid-session surface
  changes are HIGH drift findings with field paths and before/after hashes.
  Tool results and rendered prompt bodies are scanned for instruction
  overrides, credential hunts, and directions to call other tools, as
  experimental MEDIUM findings (`Experimental heuristic:`, SARIF `MCP008`) that
  never fail a HIGH gate on their own. Result excerpts are withheld. See the
  README canary section and `docs/OUTPUT-CONTRACT.md` for the bounds and fields.

### Security

- Raised the minimum `mcp` Python SDK version to 2.2.0 (`mcp>=2.2.0,<3.0`, lock
  2.3.0) for advisory GHSA-rwrf-2pqf-9j8j; the floor also covers
  GHSA-qx49-fqc8-xw99, GHSA-84m7-p3x7-pcfv, GHSA-5h93-6whr-6q8j (cross-origin
  redirects carrying custom headers in HTTP client transports), and
  GHSA-w4fh-qvv9-3v23. Users pinning an older 2.x SDK should upgrade.

### Fixed

- Harden runtime canary eligibility with MCP annotation defaults and preserve
  surface drift across transient listing or individual prompt-get failures.
  Honor advertised capabilities, follow bounded pagination, exclude dynamic
  prompt render text, count prompt-get requests, and retain redacted failures.
  Reduce benign result-injection false positives, expand secret-path and token
  detection, and classify tool redirects as medium severity. Regenerate the
  output contracts and preserve the pin-only HTML drift layout.
- Detect credential hunts by concrete secret target with the directing verb
  earlier in the same sentence, excluding `~/.ssh/config` and `.env.example`.
  Scan rendered `prompts/get` bodies with the result-injection rules. Cap
  scanned runtime text at 64 KB per result with a coverage warning and scan in
  linear time. Replace the canary name blocklist with destructive host-action
  keywords in the permission table.
- List tools, prompts, and resources in canary scans regardless of advertised
  capabilities, so served-but-unadvertised surfaces still reach the static
  checks and enabling the canary never removes them.
- Preserve the canary's last successful static inventories across listing
  failures, warn on intermittent unadvertised surfaces, and report
  prompt/resource page-limit exhaustion even when unadvertised, including in
  ordinary scans (`surface_listing_incomplete`).
- Give runtime injection findings distinct SARIF fingerprints per pattern and
  remediation text that fits tool results; static fingerprints are unchanged.
- Route explicitly configured legacy SSE servers through the MCP SSE transport.
  HTTP configurations continue using Streamable HTTP. Suppress raw SDK SSE debug
  payloads and redact session-bearing URLs in other SDK SSE diagnostics.
- Made `check_server` connect only to a uniquely discovered exact-name match.
  Unknown or ambiguous names and collected configuration parse errors now
  return a tool error before any server connection.

### Changed

- Keep synthetic sandbox scan and report-generation commands independent of
  workstation permission overrides by selecting an empty override file.
- Documented focused agent verification, isolated synthetic configuration scans,
  and browser checks for HTML report and sandbox changes in `AGENTS.md`.
- Migrated the connected MCP client, in-process MCP server, and stdio test
  fixture to MCP SDK 2 public APIs. The supported and tested range is now
  `mcp>=2.2.0,<3.0`.

### Known issues

These predate 2.8.0 unless noted and are scheduled for 2.8.1 or 2.9.0.

- Running `mcp-audit scan` (also `pin`, `watch`, and the `serve` tools) inside a
  repository discovers that repository's `.mcp.json` and `.vscode/mcp.json` and
  connects to the servers they declare. In a checkout you do not trust, add
  `--skip-connect` to `scan` and `watch`; `pin` and most `serve` tools have no
  connection-free mode, so do not run `pin` or launch `serve` from an untrusted
  checkout. The GitHub Action already defaults to `skip-connect: true`.
- Server, tool, prompt, and resource names are printed to the terminal without
  stripping control sequences, and a name containing Rich markup such as
  `[/bold]` aborts the terminal report before `--json` output is written.
- Credential redaction (default and `--redact`) does not yet scrub secrets
  passed as a separate argument value (`--token VALUE`), bare token shapes, or
  URL query strings (`?access_token=VALUE`), and pin files store launch
  arguments verbatim.
  Review field reports by hand before sharing.
- Annotation-only changes (for example `readOnlyHint` flipping to `false`) are
  not detected by `--pin-check` or `--escalation-check`, because pins hash tool
  name, description, and input schema only. The runtime canary does compare
  annotations within a session.
- Remote (`url`) servers in Cursor, Windsurf, and Claude Desktop configs are
  reported as stdio servers with a missing command instead of being connected.
- A clean canary result does not list what it could not exclude (time,
  randomness, client identity, call count beyond the budget, later sessions),
  and the canary uses the SDK's default client identity. New in 2.8.0; the
  README describes these limits.
- `monitor` cannot proxy a real MCP stdio server (it uses `Content-Length`
  framing rather than newline-delimited JSON-RPC) and will be deprecated in
  2.9.0.

## [2.7.0] - 2026-08-14

### Fixed

- Made the delivery-evidence validator lower only the affected effective claim-ceiling boundary
  when a passing claim has stale, future-dated, or wrong-boundary evidence, while preserving
  independent valid claims. It now also rejects unpaired Unicode surrogates structurally and
  canonicalizes valid surrogate pairs to the same digest as their decoded non-BMP form. Branch-state
  and retention-exception enums now reject every non-string JSON value through the same canonical
  structural-error path instead of allowing unhashable containers to escape with a traceback.
  Rejected or unknown exact-source security evidence now also removes only `source` from the emitted
  effective claim ceiling, preventing rejected evidence from remaining mechanically proven.

### Security

- Added a strict, redacted, fixture-first MCP OAuth transcript auditor for
  observable discovery, issuer, RFC 8707 resource/audience, registration,
  issuer-bound credential, and protected-resource scope bindings. The analyzer
  has no network, browser, OAuth, MCP, keychain, account, token, or credential
  path; rejects credential-looking values without reflection; bounds input,
  nesting, URLs, documents, observations, redirects, and traversal; and keeps
  incomplete or malformed evidence `UNKNOWN`. Its supported claim is limited to
  the supplied synthetic transcript and excludes token signature validation,
  PKCE correctness, IdP integrity, consent, live authorization, and production
  security.

### Added

- Hardened the delivery-evidence validator so protected-main reachability accepts only real
  booleans or null, passing claims require evidence from their own boundary, unknown branch state
  remains `UNKNOWN`, and rejected CI receipts mechanically lower the emitted claim ceiling.

- Added a bounded, deterministic repository delivery-evidence contract and stdlib-only validator
  that separates immutable integration receipts from mutable branch pointers, rejects cross-revision
  or cross-source reuse and retention-policy contradictions, and preserves independent source, local,
  CI, runtime, publication, deployment, adoption, and human-acceptance claim ceilings.

- Added `mcp-audit task-time-machine`, an offline deterministic MCP Tasks
  lifecycle simulator with strict scenario/result schemas, virtual logical
  time, stable `MCPTASK000`-`MCPTASK008` explanations, bounded JSON-RPC error
  data, and fail-closed handling for malformed, stale, future, or unsupported
  evidence.
- Added `mcp-audit result-parcel`, an offline result-delivery comparison lab
  covering inline payloads, resource references, provider/local chunk and
  progress extensions, and negotiated Tasks results across confidentiality,
  integrity, retrieval, redaction, expiry, cleanup, and UNKNOWN evidence.
- Added `mcp-audit session-resume`, an offline deterministic fault-injection
  lab for MCP Streamable HTTP session establishment, interruption, replay,
  expiry, restart, migration, concurrent reconnect, cancellation, and ambiguous
  delivery behavior. Strict versioned scenario/transcript/report contracts,
  virtual logical time, packaged synthetic fixtures, readable and canonical
  JSON output, and fail-closed malformed-input handling cover legacy
  session-bearing profiles through `2025-11-25` plus the stateless
  `2026-07-28` compatibility boundary. Safety output separates at-most-once,
  at-least-once, duplicate risk, lost-result risk, and `UNKNOWN`; exactly-once
  remains explicitly unproven.
- Added an offline `mcp-audit authorization-posture` consumer for the portable
  `McpAuthorizationPostureV1` version `1.0.0` contract. It validates strict
  Registry binding, metadata, capability, claim-ceiling, and cross-field state
  invariants; emits only policy-review or blocked advisory JSON; and has no
  network, credential, OAuth, endpoint-session, scan, grade, or mutation path.
  Producer provenance, saved-artifact freshness, and remote observations remain
  explicitly unverified or producer-asserted.
- Added experimental `mcp-audit oauth-transcript` JSON and SARIF commands with
  strict v1 fixture/report schemas, stable `MCPOAUTH000`–`MCPOAUTH007` findings,
  and vulnerable/negative/near-miss fixture triplets. The rules are pinned to
  MCP Authorization 2025-11-25 plus the current-draft snapshot retrieved
  2026-07-28 and distinguish required, recommended, deprecated, and unsupported
  checks. Valid multi-resource behavior and deprecated DCR fallback remain
  supported; wrong-resource, issuer-mix-up, changed-issuer credential reuse,
  scope mismatch, redirect mismatch, stale discovery, malformed metadata,
  credential-looking input, and missing evidence have dedicated controls.
- Hardened the OAuth transcript auditor against seven locally reproduced
  correctness defects: registration/request/response/redemption redirect drift,
  token-stage scope widening or dropping, unrequested accepted audiences,
  CIMD/persisted-credential contradictions, unavailable pre-registration,
  secret-bearing exception chains, and recommendation/deprecation output drift.
- Added an experimental, fixture-first `mcp-audit cache-contract` analyzer for
  program-owned MCP `2026-07-28` list/read cache traces. A bounded logical-clock
  state machine checks required `ttlMs`/`cacheScope`, exact request keys,
  private authorization partitions, expiry/refresh behavior, validated change
  events, linked page scope, deterministic tools ordering, and non-cacheable
  multi-round-trip results under stable `MCPCACHE000`–`MCPCACHE009` findings.
  Canonical reports are independent of wall clock and event-array
  serialization order; unsupported, malformed, ambiguous, and truncated
  evidence—including non-string pagination cursors—stays explicitly `UNKNOWN`.
  Trace descriptors use `O_NONBLOCK` where available before type and identity
  validation so a raced FIFO replacement cannot stall the offline scan, and
  conflicting principal labels inside one asserted authorization partition
  become `UNKNOWN` before private ordering is compared. Unsupported-version
  events stop at incomplete coverage instead of being graded against
  current-version cache keys.

### Release boundary details

Release status: approved
Publication decision: GO

MCPAudit 2.7.0 is a backward-compatible minor release for the additive work
landed after 2.6.0. This document authorizes the exact release-state source for
review and publication gating; tag, GitHub Release, PyPI, MCP Registry, runtime,
deployment, adoption, and user-acceptance claims still require their own live
readbacks.

#### Included capability groups

- Offline cache-contract analysis for bounded MCP list/read traces.
- Offline authorization-posture review for strict Registry-bound evidence.
- Fixture-first OAuth transcript analysis with redacted, fail-closed checks.
- Deterministic task-lifecycle, result-parcel, and session-resume laboratories.
- Repository delivery-evidence validation that keeps source, CI, runtime,
  publication, deployment, adoption, and human-acceptance claims separate.
- Security and correctness hardening for those new experimental surfaces.

#### Compatibility and package identity

- The distribution remains `mcp-audits`.
- Installed commands remain `mcp-audit`, `mcp-audits`, and
  `proof-before-action`.
- Python 3.11, 3.12, and 3.13 remain supported.
- MCP SDK 1.28.1 through the latest 1.x release is supported. The package
  excludes MCP SDK 2.x because that major version changes the connected-server
  API and is not covered by the 2.7 compatibility suite.
- No stable 2.x audit-report or SARIF field or rule identifier is removed or
  renamed by this release-identity repair.
- The new laboratories use separate strict experimental contracts; unsupported
  or incomplete evidence remains `UNKNOWN`.

#### Public-surface boundary

Release metadata, the Registry descriptor, Action examples, pre-commit example,
and `docs/release-state.json` identify 2.7.0. Until publication completes, those
source references are proposed release identities rather than proof that any
public artifact or Registry entry exists. PyPI was at 2.6.0 and the official MCP
Registry was at 2.5.0 on the last pre-release readback on 2026-08-14. Every
public claim must advance only after exact external readback.

#### Rollback

Retain `mcp-audits==2.6.0` as the package rollback pin. If rollback is required,
install that exact version and verify the resolved package and command identity.
Preserve evidence with its exact producer version and source revision.

#### Claim ceiling

Release-state source can prove repository consistency and bounded local or CI
verification only. It cannot by itself prove a tag, published artifact, Registry
entry, installed runtime, configured invocation, production use, downstream
adoption, interoperability, or human effectiveness. Missing, stale, masked, or
unverifiable external evidence remains `UNKNOWN`.

## [2.6.0] - 2026-08-05

### Security

- Removed the production Agent Governance Toolkit dependency from the synthetic
  enforcement fixture and replaced it with a repository-owned, fail-closed
  gateway contract. Raised the direct cryptography floor to 50.0.0 and Click
  floor to 8.3.3, excluding GHSA-g6cj-pr64-35w5 and GHSA-47fr-3ffg-hgmw from
  locked and distributed dependency resolution.
- Bound optional LLM permission analysis to a structured untrusted-metadata
  envelope with opaque tool IDs and separate trusted system instructions.
  Injection indicators, provider errors, refusals, non-terminal or unknown stop
  reasons, malformed output, and omitted tools now fail closed to an explicit
  `UNKNOWN` status without admitting model findings; JSON and SARIF preserve
  source trust and analyzer provenance while deterministic findings remain
  authoritative.
- Added stable attempt-evidence receipts for Proof Before Action's four
  documented observer blind spots: transient filesystem writes, no-delta
  SQLite activity, requested network destinations, and Unix-domain sockets.
  New output uses versioned observation/capsule/index v2 contracts; historical
  v1 capsules retain their original comparison and offline-report verification
  semantics, and generated JSON Schemas encode the same version-family and
  per-receipt invariants for offline consumers. The current Docker backend
  reports each as machine-readable
  `unknown`/`unsupported` with bounded provenance. Missing receipts, unresolved
  receipts, or unaccepted observed/blocked claims remain non-passing; no
  tracing privilege, host instrumentation, mount, socket, or network authority
  was added. Network-destination receipts claim counter provenance only when
  deltas were collected; timeout, missing, or regressed counters retain their
  exact degradation reason under observer-contract provenance.
- Detect URL- and host-shaped parameters throughout nested MCP tool schemas,
  including object, array-item, composition, and reachable local-reference
  branches. The walker ignores unused definition registries and non-schema
  metadata, terminates safely on cycles, and reports bounded-traversal or
  unresolved-reference gaps as visible fail-closed findings.

### Added

- Added an experimental, fixture-first `mcp-audit agent-ui` static scanner for
  program-owned MCP Apps/OpenAI metadata and A2UI v0.9 JSONL. Six stable
  authority/state/disclosure/provenance/evidence/egress rules emit deterministic
  JSON and inert offline HTML with explicit protocol/host assumptions.
  Eighteen positive, vulnerable, and negative fixtures keep unsupported
  protocols, catalogs, bindings, widget code, transports, and real-host
  behavior `UNKNOWN` rather than safe.
  Merge-review hardening also preserves prior supported A2UI contradictions,
  validates strict nested component and JSON Pointer shapes, binds host-specific
  accessibility metadata, requires authoritative approval versions, bounds
  generic JSON nesting, reconciles dual standard/OpenAI metadata, resolves
  nearest-ancestor provenance, rejects out-of-domain evidence states and
  malformed HTTPS authorities, binds bounded reads to one file descriptor, and
  uses descriptor-bound atomic no-clobber output commit.
- Added an experimental, fixture-only evidence-to-enforcement workflow pinned
  to repository-owned fixture gateway contract version 1.0.0. It keeps observed
  evidence, policy recommendation, operator approval, and effective-state proof
  as separate versioned contracts; supports only exact tool allow, deny, and
  approval decisions; and fails closed on unsupported constraints, stale or
  drifted evidence, approval mismatch, runtime mismatch, or verification
  failure. Program-owned fixture state includes cooperative mutation locking,
  behavioral negative controls, deterministic no-op verification, and rollback.

### Changed

- Upgraded the existing external field-report beta lane with a one-command
  uvx report path, explicit package-resolution and config-only privacy
  boundaries, unassisted-completion and seven-day-repeat fields, aggregate
  pass/kill thresholds, and regression checks that prevent download counts,
  self-tests, or CI activity from being reported as external adoption.
- Made config-only scan status explicit across terminal, JSON, and HTML reports,
  so zero connected and zero failed servers cannot be mistaken for a clean
  connected scan.
- Documented and enforced the solo-maintainer PyPI publication policy: the
  protected environment still requires named maintainer approval and disables
  administrator bypass, but no longer claims independent release review.

### Release boundary details

Release status: approved
Publication decision: GO

MCPAudit 2.6.0 is a backward-compatible minor release. It packages
the capabilities and maintenance changes landed on `main` since 2.5.0. It does
not change the existing 2.x audit-report or SARIF compatibility policy.

#### Included capability groups

- Agent UI Contract Auditor: an experimental, offline static scanner for
  program-owned MCP Apps/OpenAI metadata and A2UI v0.9 JSONL fixtures. It emits
  deterministic canonical JSON and inert offline HTML for six supported
  authority, state, disclosure, provenance, evidence, and egress rules.
- Nested-schema SSRF detection: bounded static traversal of object,
  array/tuple-item, composition, and reachable local-reference branches for
  URL- and host-shaped caller-controlled targets. Unsupported dynamic
  references and exhausted traversal bounds fail closed as visible findings.
- Evidence-to-enforcement: an experimental fixture-only workflow pinned to the
  repository-owned `mcpaudit-fixture-gateway-v1` contract version `1.0.0`.
  Separate observed-evidence, recommendation, approved-intent, and
  effective-state contracts support a narrow program-owned synthetic
  allow/deny/approval compatibility slice.

#### Additional changes

- Config-only connection status is explicit in terminal, JSON, and HTML output
  so a skipped connection pass cannot be mistaken for a clean connected scan.
- Release workflow and protected-environment checks retain exact tag/commit,
  artifact-hash, and OIDC boundaries while documenting the solo-maintainer
  publication policy.
- Immutable GitHub Action revisions were refreshed, ClusterFuzzLite PR fuzzing
  was added, and the SA-015 regression pins cross-SDK identity boundaries.
- The unused production-governance runtime dependency was removed from the
  fixture path. Direct `cryptography>=50.0.0,<51.0` and
  `click>=8.3.3,<9.0` security floors keep the resolved and distributed
  dependency graph outside the validated vulnerable ranges.
- The external field-report lane gained an unassisted one-command `uvx` report
  path, explicit package-resolution and config-only privacy boundaries, and
  aggregate pass/kill thresholds that exclude downloads, self-tests, and CI
  from external-adoption counts.

#### Compatibility and migration

- Python 3.11, 3.12, and 3.13 remain supported.
- The distribution remains `mcp-audits`; installed commands remain
  `mcp-audit`, `mcp-audits`, and `proof-before-action`.
- Existing 2.x report consumers may continue to accept additive optional
  fields. No stable field or SARIF rule identifier is removed or renamed.
- Agent UI and evidence-to-enforcement outputs use separate strict
  experimental contracts and do not change `AuditReport` schema version `1`.
- `server.json`, Action examples, and pre-commit examples reference public
  version 2.6.0. Those references resolve once the `v2.6.0` tag is created on
  the landed release commit.

#### Evidence and claim ceilings

Agent UI evidence is offline, static, descriptor-bound, and limited to the
supported fixture contracts. A passing fixture does not prove widget bytes,
renderer behavior, CSP enforcement, transport integrity, authentication,
authorization, host consent, interoperability, sandboxing, or real-user
workflow safety.

SSRF evidence is static and schema-derived. MCPAudit issues no request and
reads no credential value for this check. A finding or clean supported schema
does not prove runtime containment, destination enforcement, or host safety.

Evidence-to-enforcement remains experimental and fixture-only. Its program-owned
synthetic state, negative controls, readback, no-op verification, and rollback
do not authorize or establish production gateway behavior. They do not prove
host authorization integrity or production security.

Missing, stale, masked, or unverifiable external evidence remains `UNKNOWN`.
Fixture and automated evidence do not establish exhaustive ecosystem coverage,
human effectiveness, field validation, downstream adoption, or transfer to
production environments.

#### Rollback

If a package rollback is required after publication, pin `mcp-audits==2.5.0`
and read back the resolved package version. Retain 2.6.0 evidence artifacts for
verification with the matching producer rather than silently reinterpreting
them under 2.5.0.

#### Publication boundary

The release workflow publishes the built wheel and sdist to PyPI only, bound to
a tag and commit that must already exist and resolve to each other. It does not
create the tag, cut a GitHub Release, update the MCP Registry entry, move a
stable Action ref, or deploy anything. Each of those remains a separate manual
action under its own decision. Before publishing, the workflow still verifies
the tag, the commit, the artifact hashes, and the protected-environment state.

## [2.5.0] - 2026-07-19

### Security

- Raised the minimum `mcp` Python SDK version to 1.28.1, closing the vulnerable
  WebSocket origin-validation, HTTP session-principal binding, and experimental
  task-isolation ranges reported by GHSA-vj7q-gjh5-988w,
  GHSA-jpw9-pfvf-9f58, and GHSA-hvrp-rf83-w775.
- Pinned every external GitHub Action used by MCPAudit's CI, CodeQL,
  self-audit, Scorecard, composite-action, and PyPI publishing paths to an
  immutable commit while retaining the reviewed release version in comments.

### Added

- `proof-before-action` — a local-first CLI that compares a declared action
  boundary with disposable runtime observations, emits versioned JSON schemas
  and an offline evidence capsule, and verifies capsule integrity against
  explicit producer commits and independently supplied root hashes. Unknown,
  stale, masked, unmatched, or unobservable evidence remains non-authoritative.
  Its minimally capable observer protects evidence from the unprivileged,
  capability-free tested command, stops surviving descendants before the final
  archive, and fails closed when command identity, quiescence, or cleanup cannot
  be confirmed.
  Dirty, commit-unbound, ignored/untracked, or commit-mismatched local mcp-trust
  inputs now downgrade every matched entry to non-authoritative,
  detail-withholding `unverifiable` evidence. Distribution builds embed
  producer revision/dirty-state metadata, installed commands cannot inherit an
  unrelated ancestor Git commit, and mismatched external roots remain
  `authority: unverified`.
  New observations report the environment-neutral `docker` provider instead of
  assuming Colima, and valid-but-wrong-shaped trust inputs become structured
  UNKNOWN manifests rather than tracebacks. Git-ignored subject files that enter
  the staged observation now mark the subject commit dirty and non-binding.
  Subject commit binding and dependency discovery now travel with the exact
  pre-execution staged-tree hash, and trust parsing/hashing/commit comparison
  uses one captured byte snapshot to prevent clean-after-read races. No-follow,
  directory-relative source descriptors close validation-to-copy link races,
  while legacy observation-v1 capsules remain parseable but verify invalid
  without the staged subject binding required of all authoritative capsules.
  Directory traversal/reopen
  failures and accepted-but-untraversed directories now block instead of
  silently omitting a changing subtree. Nested mcp-trust seed identities and
  grade-bearing snapshot fields are type-validated before any row can become
  current evidence; snapshot chronology and network-isolation proof also fail
  closed before a record can remain current. Filesystem and database final-state
  snapshots now report incomplete for transient-attempt coverage, IPv6 counters
  join IPv4 network evidence, and same-day trust freshness uses a deterministic
  end-of-day bound. Contradictory `not_applicable` sandbox/network records cannot
  satisfy network-isolation proof. Docker staging is bound to the initially
  resolved immutable image ID, and complete surfaces with unknown state fields
  remain non-passing. Contradictory complete-surface fields also remain
  non-passing, and the custom PEP 517 requirement hooks delegate correctly to
  uv-build instead of recursing. Contradictory trust state/match/authority
  combinations are rejected, while malformed package, Python, and registry
  dependency-manifest shapes produce partial discovery diagnostics rather than
  tracebacks or falsely complete coverage. Registry scalar fields no longer
  coerce malformed values, trust entries bind the complete unique dependency
  occurrence, `current` evidence requires a complete authoritative scan record,
  and masked evidence withholds every scan detail. Capsule verification
  recomputes the comparison, staged-subject trust binding, and offline HTML
  projection instead of accepting a merely self-consistent rehash. Current and
  stale entries must agree with clean committed source chronology, and current
  evidence requires complete diagnostic-free dependency discovery. Command
  identity is bound to canonical recorded argv, and verification rejects
  noncanonical capsule or index encodings. Untrusted JSON is validated without
  scalar coercion, and float/canonicalization failures return structured invalid
  results instead of escaping the verifier. Malformed repository command, URL,
  argument, environment, header, or transport fields now make discovery partial
  instead of being normalized into a trust match. Query-bearing remote URLs no
  longer alias their base endpoint, and npm package-selection/call options
  cannot be skipped to apply trust to a different positional argument. Remote
  paths preserve trailing slashes, and Boolean trust schema versions fail shape
  validation instead of passing as Python integers. Raw remote URL controls and
  invalid ports become partial discovery diagnostics. Complete observers must
  treat transient filesystem/database attempts as effects, and verification
  rejects any capsule missing either staged-subject binding. Inspection now
  requires an independently supplied exact image ID before image-provided
  observer tools run, and IP-counter observations remain incomplete because
  Unix-domain socket activity is not observed. Staging preserves and binds Git
  executable mode so the observed subject cannot silently differ from the
  reviewed revision, and the attached evidence archive streams to a bounded host
  file instead of accumulating untrusted output in memory.
- `pin_baseline_corrupted` warning code — a pin baseline file that exists but
  cannot be parsed now emits its own `ScanWarning` (naming the file and the
  parse error) instead of folding into `pin_baseline_missing`. A corrupted
  baseline can mask a wiped or tampered pin store, which is a materially
  different condition from never having pinned. Extends the strict-write
  honesty from 2.3.0 (`PinFileError` refuses mutations through unparseable
  files) to the read/report path. (#158)

### Release boundary details

Release status: approved
Publication decision: GO

MCPAudit 2.5.0 is an approved backward-compatible minor release. It packages the
capabilities added since 2.4.0 and the dependency and workflow hardening already
landed on `main`. It does not change the existing 2.x audit-report or SARIF
compatibility policy.

#### Included

- Proof Before Action: declaration, disposable observation, comparison,
  release-trust manifest, deterministic evidence capsule, offline HTML, and
  independent verification.
- ProofOS PostgreSQL verification and SafeForge pre-install/runtime evidence.
- Structured handling for corrupted pin baselines.
- Preservation of escalation categories in terminal output.
- A minimum `mcp` SDK version of 1.28.1 and immutable reviewed GitHub Action
  revisions.

#### Compatibility and migration

- Python 3.11, 3.12, and 3.13 remain supported.
- The distribution remains `mcp-audits`; the installed commands are
  `mcp-audit`, `mcp-audits`, and `proof-before-action`.
- Existing 2.x report consumers may continue to accept additive optional
  fields. No stable field or SARIF rule identifier is removed or renamed.
- Environments that deliberately constrained `mcp<1.28.1` must upgrade that
  dependency before installing 2.5.0.

#### Security posture

Proof Before Action is local-first and fail-closed at its evidence boundaries.
Unknown, stale, masked, unmatched, incomplete, unobservable, dirty, or
authority-unverified evidence does not become a passing safety claim. Capsule
verification binds the staged subject, producer revision, report projection,
and an independently supplied root hash.

This evidence is narrower than a general sandbox guarantee. The Docker observer
does not prove complete Unix-domain socket coverage, host-kernel isolation, or
safety outside the declared and observed surfaces. Release-trust claims remain
only as authoritative as their exact producer/subject bindings and independently
supplied root.

#### Process limitations

- The repository currently has one eligible human collaborator. Automated
  review, CodeQL, CI, and permission-diff evidence reduce risk but do not replace
  independent human review.
- Continuous fuzzing is not yet integrated. Deterministic fixture and
  adversarial tests cover the shipped boundaries, but they are not a substitute
  for a maintained fuzzing service.
- The project is not enrolled in the OpenSSF Best Practices badge program.
- Two independent redacted field reports have not been collected, so broad
  downstream environment compatibility remains unproven.

#### Rollback

Prefer reverting the consuming configuration while retaining MCPAudit 2.5.0 and
the `mcp>=1.28.1` security floor. Do not describe the existing `v2.4.0` Action
or pre-commit tag as a security-safe rollback: its published dependency metadata
allows vulnerable MCP SDK versions.

If an emergency package rollback is unavoidable, constrain both packages and
read back the resolved versions:

```bash
python -m pip install "mcp-audits==2.4.0" "mcp>=1.28.1"
python -c 'from importlib.metadata import version; print(version("mcp-audits"), version("mcp"))'
```

Evidence produced with new Proof Before Action schemas should be retained and
verified with the matching 2.5.0 producer rather than silently downgraded.

#### Publication boundary

The approved release state records that 2.5.0 is ready for the separately
authorized public release path. Publication still requires approval bound to the
exact landed commit and tag. The manual publish workflow builds and exposes the
exact wheel and sdist hashes before the environment-bound publish job, and the
`pypi` environment requires named maintainer approval with administrator-bypass
protection enforced. This release uses an explicit solo-maintainer publication
policy rather than an independent-review gate.

## [2.4.0] - 2026-07-03

### Added

- `AuditReport.warnings` — structured `ScanWarning` entries for every requested
  check that was skipped or degraded (missing/stale pin baseline, missing
  credential or dependency, ignored option). Previously these were
  console-only, so JSON and MCP-server consumers could not distinguish
  "checked, clean" from "check silently skipped". Additive: `schema_version`
  stays `1`; the code vocabulary is documented in docs/OUTPUT-CONTRACT.md.

### Changed

- MCP server `get_*_findings` tools now return `{"findings": [...],
  "warnings": [...]}` instead of a bare findings list, so a caller can tell an
  empty result apart from a check that could not run (e.g. a drift tool called
  with no pin baseline). `scan_mcp_servers` carries the same warnings via the
  report's `warnings` field.

## [2.3.0] - 2026-07-03

### Added

- Added `mcp_audit.engine` — the public scan-engine module. `run_scan()` plus a
  frozen `ScanOptions` dataclass replace the private 24-argument
  `cli._run_scan_core` as the one sanctioned entry point into the scan pipeline
  (discover → connect → analyze → score). The engine is silent by default and
  only renders progress/warnings when a caller passes a rich `Console`, so
  library and MCP-server callers can never leak scan chatter onto
  machine-readable channels.
- Added `schema_version` (currently `1`, exported as
  `models.AUDIT_REPORT_SCHEMA_VERSION`) to `AuditReport` so downstream
  consumers (mcp-trust, shadow-mcp, hosted `mcp_audit.api` callers) can detect
  contract drift at runtime. Additive fields do not bump it.
- Added `mcp_audit.confighealth` — config-health analysis
  (`config_health_findings`, `duplicate_server_config_counts`) extracted from
  `cli.py` into its own importable module.

- Added the `mcp-name: io.github.saagpatel/mcp-audit` registry-ownership marker to
  the README so the official MCP registry can verify PyPI namespace ownership.
- Published `server.json` for the official MCP registry
  (`io.github.saagpatel/mcp-audit`) plus a `mcp-audits` console-script alias, so
  the auditor launches as an MCP server via `uvx mcp-audits serve`.
- Added a public-safe MCP Prompt-Injection Sandbox under `examples/sandbox/`
  with synthetic configs, benign twins, MCPAudit-style config-only findings,
  connected tool metadata fixtures, docs, and public-safety tests.

### Changed

- `mcp_audit.cli`, the MCP server tools (`serve`), `watch`, and
  `mcp_audit.api` are now thin consumers of `mcp_audit.engine`; the MCP server
  tools no longer print engine warnings onto stdout (which carries MCP stdio
  protocol frames), and `pin` flows call the engine directly.
- A missing or unparseable `--config` path is now a hard error (`run_scan`
  raises `ValueError`; the CLI exits with a clear message) instead of printing
  a warning and continuing with an empty server list — a typo'd path can no
  longer degrade into a clean zero-finding report that passes downstream
  gates.

### Deprecated

- `mcp_audit.cli._run_scan_core` is now a compatibility shim that emits a
  `DeprecationWarning` and delegates to `mcp_audit.engine.run_scan`. External
  callers (e.g. shadow-mcp) should migrate to `mcp_audit.engine`.

### Fixed

- Tightened capability keyword matching so patterns match identifier-like
  tokens rather than substrings inside ordinary words, reducing false positives
  such as `port` in `report` or `post` in `postgres`.

## [2.2.1] - 2026-06-27

### Changed

- Refreshed docs and package metadata so the next PyPI package can reflect the
  cleaned public-facing README and stable compatibility wording.
- Softened unsupported false-positive wording in shadowing and escalation
  documentation/docstrings. Findings remain scoped to concrete cross-server
  tool-name collisions or reviewed baseline deltas.
- No scanner behavior, output contract, or policy-gate semantics changed.

## [2.2.0] - 2026-06-20

### Added

- **Programmatic config-only scan API** (`mcp_audit.api`) — `parse_config`,
  `scan_config_only`, and `scan_config_only_dict` run the exact config-only,
  skip-connect scan engine on an MCP client config already in memory (a parsed
  mapping or raw JSON), for hosted callers such as a "paste your MCP config →
  trust score" page. The path never spawns a server process and never makes a
  network request — only declared configuration is statically inferred, matching
  `mcp-audit scan --config <file> --config-only --skip-connect`. The discoverer's
  format handling is shared via `discovery.claude_code.parse_mapping`, and
  `_run_scan_core` accepts a pre-parsed `servers` list so discovery (and all
  filesystem access) is skipped when the caller supplies one. `scan_config_only_dict`
  scrubs host/username identifiers by default and refuses to run inside an active
  event loop.

## [2.1.0] - 2026-06-12

### Added

- **Rule of Two posture** on lethal-trifecta findings — every fired trifecta finding
  (per-server `MCP013` and fleet `MCP014`) now carries an advisory `rule_of_two` posture
  after Meta's Oct 2025 framework: which single leg to drop to break the trifecta, the
  concrete remediation, and the two alternatives. Deterministic heuristic — prefer
  dropping Leg 3 (exfiltration, enforceable via `--egress-check`) when present, else the
  fewest-tools leg. Purely advisory: it never changes *when* the trifecta fires. Renders
  in the terminal, HTML, and SARIF reports. See `docs/TRIFECTA-DETECTION.md`.
- **Egress detection** (`scan --egress-check`, opt-in) — audits *where* an MCP server may
  send data, complementing SSRF's "can a caller steer the destination?". Flags fixed
  destinations outside `--egress-allowlist` (`MCP040`, MEDIUM), unbounded caller-controlled
  targets (`MCP041`, HIGH), and a **trusted-destination residual** (`MCP042`, LOW/MEDIUM) for
  an allowlisted host that is multi-tenant or credential-bearing — the January 2026 Claude
  Cowork lesson that a trusted host is not automatically a safe destination. Static and
  schema/URI-derived; reuses the SSRF host primitives; never issues a request or reads a
  credential value. Gated in policy via the dedicated `fail_on.egress` key, with
  `egress_allowlist` / `multi_tenant_hosts` policy config that merges with the CLI flags.
  A per-server `servers.<name>.egress_allowlist` unions extra trusted destinations onto the
  global allowlist for that server only (mirroring per-server `denied_permissions`).
  `--egress-check` runs SSRF internally to map outbound destinations; those SSRF findings
  are reported only when `--ssrf-check` is also passed.
  Renders in the terminal, HTML, and SARIF reports. See `docs/EGRESS-DETECTION.md` and
  `examples/policies/egress.yaml`.

## [2.0.0] - 2026-06-07

### Changed

- **Distribution rename:** PyPI package is now `mcp-audits` (was `mcp-permission-audit`).
  The CLI command (`mcp-audit`), import package (`mcp_audit`), and all behavior are
  unchanged. Existing installs of `mcp-permission-audit` continue to work; future
  releases will only publish to `mcp-audits`. Update your install path:
  `uv tool install mcp-audits` / `pip install mcp-audits`.

## [1.13.1] - 2026-06-07

### Changed

- Refreshed the published package metadata/docs so PyPI shows the canonical
  external field-report command with `--redact`:
  `mcp-audit scan --skip-connect --json mcp-audit-field-report.json --redact`.
  No scanner behavior or output contract changes.

## [1.13.0] - 2026-06-06

### Added

- Added opt-in **field-report redaction** (`scan --redact`). On top of the always-on
  credential-value redaction, it scrubs the machine hostname and home-directory usernames
  (`/Users/<name>`, `/home/<name>`, `C:\Users\<name>`) from `--json`, `--sarif`, and `--html`
  output, so a config-only field report is safe to share publicly. Path *shape* is preserved
  (only the identifying segment is replaced); terminal output keeps real values for local
  readability. Server names are replaced with stable per-report aliases (`server-01`, …)
  everywhere they appear — structured fields, free-text summaries, and command basenames; the
  field-report redaction checklist remains the backstop for any residual free-text specifics.

## [1.12.0] - 2026-06-02

### Added

- Added opt-in, network-gated **byte-level artifact verification** (`scan --download-artifacts`,
  rule `MCP026`). Where `MCP025` compares the registry's *published* hash, this downloads the
  actual bytes the registry serves, hashes them, and checks them against both the registry's
  own published hash and a byte-hash captured at pin time:
  - `PUBLISHED_MISMATCH` (HIGH) — served bytes do not match the registry's own published hash:
    a CDN, mirror, or man-in-the-middle serving content inconsistent with the registry's
    integrity metadata (a content-level signal `MCP025` cannot see).
  - `BASELINE_MISMATCH` (HIGH) — a file pinned at baseline now serves different bytes or has
    vanished (republish-in-place / tampering, proven at the byte level). Verification is
    per distribution file, so a *newly added* file on a frozen version (e.g. a late wheel
    upload) is reported as an advisory **MEDIUM** rather than a false HIGH — and is never
    silently ignored.
  - `UNVERIFIED` (MEDIUM) — bytes could not be downloaded or hashed (unreachable, withdrawn,
    over the size/file-count cap, or a download host not on the registry/CDN allowlist).

  Pin-time capture verifies bytes against the published hash *before* baselining and refuses
  (with a warning, surfaced in `pin --refresh --json` as `artifact_warnings`) to baseline bytes
  that disagree — never trusting poisoned bytes. Downloads stream through bounded hashers
  (64 MiB/file, 24-file cap), never to disk, and only to an allowlist of registry/CDN hosts
  re-validated on every redirect hop (SSRF guard). npm consistency is verified against whichever
  SRI algorithm the registry actually published (sha256/384/512). Network is contacted **only**
  under `--download-artifacts` (on both `pin` to capture the baseline and `scan` to compare).
  Added `fail_on.artifact_verify` policy gate, SARIF rule `MCP026`, terminal + HTML report
  sections, and a `get_artifact_verify_findings` MCP server tool.

### Changed

- When both `--verify-artifacts` and `--download-artifacts` run, a package's registry metadata
  JSON (which carries both the published hash and the artifact download URL) is now fetched once
  per scan via a shared, lock-guarded client cache instead of once per check.

## [1.11.0] - 2026-05-31

### Added

- Added opt-in, network-gated registry package verification (`scan --verify-artifacts`,
  rule `MCP025`). For package-runner launches (`npx pkg@x` / `uvx pkg`) the meaningful
  artifact is the remote package, not the on-disk runner; this compares the
  **registry-published hash** (npm `dist.integrity`, PyPI per-file sha256s) for the
  exact pinned `package@version` against the hash captured at pin time. A changed
  published hash for a fixed version is HIGH (republish-in-place / tampering — a
  registry must never serve different bytes for the same version); an unverifiable
  fetch is MEDIUM. Network is contacted **only** under `--verify-artifacts` (on both
  `pin` to capture the baseline and `scan` to compare); a version *float* is deferred
  to provenance (MCP021). Covers npm + PyPI. Added `fail_on.package_verify` policy
  gate, SARIF rule MCP025, terminal + HTML report sections, a `get_package_verify_findings`
  MCP server tool, and `docs/PACKAGE-VERIFICATION.md` + `examples/policies/package-verify-ci.yaml`.
- Added an opt-in SSRF host allowlist (`scan --ssrf-allowlist host1,host2`). When
  supplied, it suppresses SSRF findings whose **fixed, non-templated** target host
  is allowlisted (subdomains included) — e.g. a resource `https://api.trusted.com/{id}`.
  Findings with a caller-controlled target (templated host, or a tool URL/host
  param) are **never** suppressed, since the allowlist cannot constrain them. The
  default (no allowlist) is a no-op; this is user-driven ground truth and does not
  change the scorer or any default severity. The number suppressed is reported.

### Changed

- `scan --provenance-check` / `--integrity-check` now emit a per-server warning
  when a scanned server is pinned but its baseline predates launch-config /
  artifact-hash capture (previously those servers were silently skipped). The
  message names the servers and points to `mcp-audit pin` to re-capture.

## [1.10.0] - 2026-05-31

### Added

- Added optional launch-artifact integrity detection (`scan --integrity-check`).
  It hashes the on-disk artifact a server launches — the resolved command binary
  and any local script passed as an argument — and flags drift vs the pin
  baseline: `MCP024` (HIGH) when the SHA-256 changed, MEDIUM when the pinned file
  is gone from its path. The launch command string can stay byte-identical while
  the file it points at is swapped underneath you, so this catches a supply-chain
  substitution that the schema and provenance (config-string) checks cannot see.
  Offline and deterministic — only local bytes are hashed (capped at 64 MiB per
  file); nothing is fetched. The pin baseline now snapshots artifact hashes;
  `--integrity-check` implies a pin comparison and baselines pinned before this
  release are skipped until re-pinned. Package-runner launches (`npx`/`uvx`) hash
  the runner binary, not the remote package — registry-artifact verification is a
  separate, network-gated follow-up. Added `fail_on.integrity` policy gate, SARIF
  rule MCP024 (category `integrity`), a terminal report section, a
  `get_integrity_findings` MCP server tool, and `docs/INTEGRITY-DETECTION.md` +
  `examples/policies/integrity-aware-ci.yaml`.
- `pin --refresh <server>` now surfaces capability-escalation (`MCP018`/`MCP019`)
  and launch-config/provenance (`MCP020`–`MCP023`) deltas vs the pin baseline in
  the same review, alongside schema drift — shown **unconditionally** (no
  `--escalation-check` / `--provenance-check` needed), since a refresh is the
  review-before-bless moment where a rug-pull or launch swap must not slip
  through. Both the terminal review and `--json` output gain `escalation` and
  `provenance` sections.

## [1.9.0] - 2026-05-31

### Added

- Added a composite **GitHub Action** (`action.yml` at the repo root, usable as
  `uses: saagpatel/MCPAudit@v1.9.0`) so CI adoption is a single step instead of a
  hand-assembled install + scan + upload workflow. It runs config-only by default
  (`skip-connect: "true"`), writes SARIF, and uploads it to GitHub code scanning
  when `upload-sarif` is `true`. A failing `policy` exits `2` *after* the report is
  written and SARIF is uploaded, so the gate is enforced without losing artifacts.
  Inputs (`version`, `args`, `skip-connect`, `clients`, `config`, `policy`, `sarif`,
  `json`, `upload-sarif`, `working-directory`) are passed to the command via
  environment variables — never interpolated into the shell — so crafted input
  values cannot inject commands. Outputs: `sarif-file`, `json-file`, `exit-code`.
- Added a **pre-commit hook** (`.pre-commit-hooks.yaml`, `id: mcp-audit`) that audits
  repo-local MCP configs on commit, config-only (never spawns or connects). It
  triggers when a repo-root `.mcp.json` or a `.vscode/mcp.json` changes.
- Claude Code discovery now also reads a repo-root `.mcp.json` (Claude Code's
  project-shared config, top-level `mcpServers`) relative to the current working
  directory, so repo-local servers are audited in CI and pre-commit runs. Absent
  files are skipped, so this is a no-op outside a repo that commits `.mcp.json`.
- Added a `Self Audit` workflow that dogfoods the composite action (`uses: ./`) on
  every push, exercising the published install -> scan -> SARIF -> upload contract.

### Fixed

- `scan` now writes requested `--json` / `--sarif` / `--html` report files even
  when no MCP servers are discovered (previously it returned early and wrote
  nothing). CI consumers such as SARIF upload always receive a valid artifact.

## [1.8.0] - 2026-05-31

### Added

- Added optional launch-config / provenance drift detection (`scan --provenance-check`)
  that compares a server's launch configuration against its pin baseline and flags
  supply-chain changes the tool-schema check cannot see — a server can keep identical
  tool schemas while repointing `npx pkg@1.2.3` to `@latest`, swapping its binary,
  gaining `--no-sandbox`, or changing its HTTP endpoint. Four rule kinds:
  - **MCP020 (command)** — command/binary or transport changed (HIGH).
  - **MCP021 (args)** — launch arguments changed (version float, package swap, new flag);
    MEDIUM, or HIGH if a known-dangerous flag (`--no-sandbox`, `--dangerously-*`, …) was gained.
  - **MCP022 (url)** — HTTP endpoint/URL changed (HIGH).
  - **MCP023 (credentials)** — declared env/header KEY-NAME set changed (MEDIUM).
  The pin baseline now snapshots the launch config (command, args, url, transport, and
  env/header **key names only — never values**). `--provenance-check` implies a pin
  comparison; baselines pinned before this release are skipped until re-pinned. Findings
  are a pure delta, so an unchanged launch config produces nothing. Added
  `fail_on.provenance` policy gate, SARIF rules MCP020–MCP023 (category `provenance`),
  a terminal report section, a `get_provenance_findings` MCP server tool, and
  `docs/PROVENANCE-DETECTION.md` + `examples/policies/provenance-aware-ci.yaml`.
- Added a single-file HTML report output (`scan --html PATH`) alongside the
  existing terminal/JSON/SARIF formats. The report is self-contained (inline CSS,
  no JavaScript, no external resources) so it renders offline and can be shared
  as-is. It surfaces every finding type (permissions, prompt-injection, SSRF,
  trifecta, escalation, drift, fleet shadowing, config health, policy result).
  Built from a redacted report copy, and every dynamic value is HTML-escaped so
  an attacker-influenceable tool description can never turn the report into an
  XSS vector.
- Added optional capability-escalation ("rug pull") detection (`scan --escalation-check`)
  that compares each tool against its operator-blessed pin baseline and flags
  security-significant escalations over time. Two rule kinds:
  - **MCP018 (capability)** — a pinned tool GAINED a dangerous permission category it
    did not hold when pinned. HIGH when the gained category is
    `exfiltration`/`shell_execution`/`destructive`; MEDIUM for `file_write`/`network`.
  - **MCP019 (description-injection)** — a pinned tool's description GAINED
    prompt-injection pattern(s) absent from the baseline.
- `--escalation-check` implies a pin comparison: it reuses the pin store as the
  baseline (run `mcp-audit pin` first). Findings are a pure delta against the
  baseline — a tool matching its pin produces nothing, so findings stay scoped to
  reviewed baseline deltas. The check reuses the existing permission and
  injection analyzers; no new inference is performed and no network request is made.
- Added `fail_on.escalation` policy gate, SARIF rules MCP018/MCP019
  (category `capability_escalation`), a terminal "Capability Escalation" report
  section, and a `get_escalation_findings` MCP server tool.
- Drift output stays gated on `--pin-check`; `--escalation-check` alone emits only
  escalation findings.
- New docs: `docs/ESCALATION-DETECTION.md` and
  `examples/policies/escalation-aware-ci.yaml`.

## [1.7.0] - 2026-05-31

### Added

- Added optional lethal-trifecta / toxic-flow detection (`scan --trifecta-check`)
  that identifies when MCP servers cover the canonical agent-exfiltration attack
  surface with three calibrated legs: (1) sensitive data access (`file_read`
  permission), (2) untrusted-content ingestion (SSRF-detector-flagged tool/resource
  OR a tool name/description carrying a fetch verb — NOT the broad `network`
  category, which fires on ~86% of servers and is non-discriminating), and (3)
  exfiltration capability (`exfiltration` permission only — `shell_execution` and
  `file_write` alone do not enable exfiltration and are excluded). The check is
  static and inference-derived: it re-uses findings already computed by the scanner
  and never issues network requests or reads credential values.
- Two finding tiers: per-server (HIGH, `MCP013`) when a single server covers all
  three legs, and fleet-level advisory (MEDIUM, `MCP014`) when the trifecta is
  only assembled by combining multiple servers. Fleet findings are non-redundant:
  suppressed whenever any per-server finding fires.
- Added `ServerAudit.trifecta_findings` (per-server, list) and
  `AuditReport.fleet_trifecta_findings` (fleet-level, top-level list) to the JSON
  output. Both fields default to empty and are only populated with
  `--trifecta-check`.
- Added stable SARIF rule IDs `MCP013` (per-server HIGH) and `MCP014` (fleet
  advisory MEDIUM), a trifecta terminal section, a `get_trifecta_findings` MCP
  server tool, a trifecta report fixture, unit and integration test coverage, and
  `docs/TRIFECTA-DETECTION.md`.
- Added a dedicated `fail_on.trifecta` policy gate (opt-in; not covered by the
  broad `fail_on.severity` shortcut, so existing policy files keep their previous
  behavior). See `examples/policies/trifecta-aware-ci.yaml`.
- This is a minor version bump candidate (`1.7.0`) — all changes are additive and
  backward-compatible.
- Added optional cross-server tool-name shadowing detection (`scan --shadow-check`)
  that flags when two or more configured MCP servers expose tools with colliding or
  confusable names — a vector for tricking an AI agent into routing a call to the
  wrong (possibly malicious) server. Three tiers: exact-name collision (HIGH,
  `MCP015`), normalised collision after case-fold and separator strip (MEDIUM,
  `MCP016`), and homoglyph collision where non-ASCII confusable codepoints spoof an
  ASCII tool name (HIGH, `MCP017`). The detector is fleet-level only (tool names are
  unique within a single server by the MCP spec), offline, and deterministic — no
  network requests, no new runtime dependencies, no credential-value reads.
- In a 21-server real-world corpus there are zero exact or normalised collisions
  (legit servers namespace their tools). Exact-match HIGH findings are designed
  to stay low-noise because the detector avoids fuzzy matching and reports only
  concrete cross-server collisions.
- Added `AuditReport.shadowing_findings` (top-level list, populated only with
  `--shadow-check`; defaults to empty so all existing consumers are unaffected),
  stable SARIF rule IDs MCP015/016/017, a shadowing terminal section, a
  `get_shadowing_findings` MCP server tool, a shadowing report fixture, unit and
  integration test coverage, and `docs/SHADOWING-DETECTION.md`.
- Added a dedicated `fail_on.shadowing` policy gate (opt-in; not covered by the
  broad `fail_on.severity` shortcut). See `examples/policies/shadowing-aware-ci.yaml`.

## [1.6.0] - 2026-05-30

### Added

- Added optional SSRF detection (`scan --ssrf-check`) that flags MCP tools and
  resources whose interface lets a caller steer a server-side request target —
  URL/host parameters paired with fetch verbs, and caller-templated remote
  resource hosts. The check is static and schema-derived: it never issues a
  network request and never reads a credential value.
- Added stable SARIF rule IDs `MCP011` (high) and `MCP012` (medium/low), an
  additive `ssrf_findings` list on each `ServerAudit`, an SSRF terminal section,
  a `get_ssrf_findings` MCP server tool, an SSRF report fixture, integration
  coverage, and `docs/SSRF-DETECTION.md`.
- Added a dedicated `fail_on.ssrf` policy gate (opt-in; not covered by the broad
  `fail_on.severity` shortcut, so existing policy files keep their behavior).
- Extended SSRF resource detection to non-web remote schemes (git, s3, gs, az,
  azure, mongodb, mysql, postgres, redis), aligned with the resource permission
  analyzer, so a caller-templated database/cache/bucket/git host is flagged like
  a templated web host. Added the `ssrf-aware-ci.yaml` example policy.

## [1.5.5] - 2026-05-10

### Added

- Added an external field-report request packet with copy-paste contributor
  instructions, redaction guidance, and maintainer triage steps.
- Added tests that keep the request packet linked from public docs and aligned
  with the external evidence issues.

### Changed

- Refreshed field-report, roadmap, beta-readiness, feedback, README, and release
  metadata for the `1.5.5` outreach polish lane.

## [1.5.4] - 2026-05-10

### Added

- Added the external field-evidence milestone and issue links to beta-readiness,
  field-report, roadmap, feedback, and README docs.
- Added tests that keep the external field-evidence milestone and issue links
  visible in public docs.

### Changed

- Refreshed release metadata for the `1.5.4` coordination polish lane.

## [1.5.3] - 2026-05-10

### Added

- Added a dedicated public field-report issue template for config-only external
  beta-readiness evidence.
- Added tests that keep field-report intake docs, templates, and beta-readiness
  notes aligned.

### Changed

- Expanded field-report and feedback-to-fixtures docs with the external intake
  path, fixture acceptance bar, and beta blocker.
- Refreshed beta-readiness and roadmap docs for the `1.5.3` polish lane.

## [1.5.2] - 2026-05-10

### Added

- Added consumer-contract tests that exercise Python, Node, and dashboard
  examples against compatibility and field-report fixtures.
- Added redacted field-report fixtures for mixed, single-client, and quiet
  config-only setup shapes.
- Added field-report evidence docs and release decision notes.

### Changed

- Refreshed roadmap and beta-readiness evidence docs for the `1.5.2` polish
  lane.

## [1.5.1] - 2026-05-10

### Added

- Added output-contract upgrade compatibility fixtures for older report shapes
  and additive future fields.
- Added beta-readiness evidence notes from config-only, non-spawning scans of
  real local MCP setup shapes.

### Changed

- Refreshed beta, stable, output-contract, and roadmap docs for the `1.5.x`
  readiness state.

## [1.5.0] - 2026-05-10

### Added

- Added adoption smoke coverage for docs, CI examples, report artifacts, and
  `1.5` milestone tracking.
- Added redacted config-health fixtures for local shadowing, remote credential
  headers, and shell-wrapped remote arguments.
- Added prompt/resource scoring validation cases for issue tracker, browser
  automation, and resource-injection metadata.
- Added a `1.5` release decision note documenting why this line ships as
  adoption hardening instead of beta.

### Changed

- Updated the composite scoring proposal with the latest fixture evidence while
  keeping `risk_score.composite` unchanged.

## [1.4.3] - 2026-05-10

### Added

- Added `mcp-audit pin --clear-stale` for dry-run bulk stale pin cleanup, with
  `--apply` required before removing baselines.
- Added a documented combined-score proposal for future prompt/resource scoring
  migration without changing `risk_score.composite`.

### Changed

- Expanded the dashboard JSON consumer summary with status counts, max risk
  values, policy failure count, and attention rows.

## [1.4.2] - 2026-05-10

### Added

- Added calendar, container registry, and vault-style prompt/resource
  calibration cases plus an additional benign glossary case.
- Added a dashboard status-page style report fixture for JSON consumer examples.

### Changed

- Updated roadmap and feedback guidance to reflect the current `1.4.2` project
  state and the fixture evidence still needed before scoring changes.

## [1.4.1] - 2026-05-10

### Added

- Added GitHub, PostgreSQL, and Slack-style prompt/resource calibration cases
  for `non_tool_risk` fixture depth.
- Added a dashboard-oriented JSON consumer example for CI summaries.

### Changed

- Clarified remediation guidance for intentional project-local server shadowing
  before pinning.

## [1.4.0] - 2026-05-10

### Added

- Added config-health diagnostics for missing local stdio command paths and
  server names that conflict across global and project scopes.
- Added config-health diagnostics for package-runner source review and duplicate
  server names that point at different commands or URLs.
- Added a GitHub Actions example for `fail_on.config_health` and expanded JSON
  consumer examples with config-health severity summaries.
- Added `docs/ROADMAP-NEXT.md` for the post-`1.3.0` roadmap.

## [1.3.0] - 2026-05-10

### Added

- Added optional `fail_on.config_health` policy gates, including per-server
  overrides, for structured config-health findings.

## [1.2.0] - 2026-05-10

### Added

- Added structured `config_health_findings` to JSON reports for duplicate server
  names, missing stdio commands, deprecated SSE transports, shell-wrapper
  launches, remote endpoints, remote URL arguments, and credential-heavy
  configs.

## [1.1.4] - 2026-05-10

### Added

- Added config-health warnings to `discover` and `scan` so duplicate names,
  missing stdio commands, deprecated SSE transports, shell-wrapper launches,
  remote endpoints, and credential-heavy configs are visible before pinning or
  connected scans.

## [1.1.3] - 2026-05-10

### Added

- Added a golden rollout guide for staged MCPAudit adoption from config-only
  review through policy gates.
- Added a Qdrant-style vector database validation fixture for semantic-search
  storage and lookup calibration.

### Fixed

- Prevented ambiguous pin and pin refresh writes when multiple discovered MCP
  configs share the same server name.

## [1.1.2] - 2026-05-10

### Added

- Added CI and workstation examples for read-only stale pin review.
- Added fixture-ready feedback guidance so public reports can become safer,
  smaller regression tests.

## [1.1.1] - 2026-05-10

### Added

- Added `1.1` adoption notes with JSON parsing examples for `non_tool_risk`.
- Added a generated JSON Schema artifact for output consumers.
- Added policy-pack guidance that maps example policies to adoption scenarios.
- Added Python and Node JSON consumer examples for compact report summaries.
- Added non-tool calibration cases for prompt/resource capability and injection
  signals.
- Added `mcp-audit pin --stale` for read-only review of pinned servers that are
  no longer present in discovered MCP configs.

## [1.1.0] - 2026-05-09

### Added

- Added additive `non_tool_risk` scoring for prompt and resource capability or
  injection findings without changing `risk_score.composite`.
- Added terminal and JSON coverage for the non-tool risk signal.
- Added regression coverage for LLM confidence scoring, non-tool scoring, and
  output-contract compatibility.
- Added CI workflow examples for GitHub SARIF upload and JSON policy gates.
- Added a browser-automation CI policy profile for reviewed Playwright and
  Puppeteer-style MCP servers.
- Added Notion, Linear, and Atlassian validation fixtures to expand the
  real-world server corpus.
- Added a `1.1` roadmap for additive post-stable product depth.

### Changed

- Bumped the package to `1.1.0` for the first stable minor feature release.
- Refined stable output-contract wording for compatible `1.x` additive fields.
- Linked feedback, adoption, and roadmap docs to the new stable-era examples.

## [1.0.0] - 2026-05-09

### Changed

- Promoted MCPAudit from release candidate to stable `1.0.0`.
- Made whole-repo strict typing (`uv run mypy .`) the canonical type gate after
  repairing test and fixture typing debt.
- Refreshed release, roadmap, security, and readiness docs so stable public
  claims match live CLI behavior and published package metadata.

## [1.0.0rc1] - 2026-05-09

### Changed

- Promoted the package to the first `1.0.0` release candidate.
- Refreshed `CLAUDE.md`, SECURITY, beta readiness, stable readiness, and release
  checklist docs against live CLI behavior and packaging metadata.
- Added `scan --config-only` for isolated audits of a single explicit config
  file without also scanning locally discovered MCP client configs.
- Recorded the stable scoring decision: prompt/resource findings remain
  reportable and policy-gatable, but outside `risk_score.composite` for
  `1.0.0`.

## [1.0.0b3] - 2026-05-09

### Added

- Added stable-readiness documentation with the go/no-go bar for `1.0.0`.
- Added a prompt/resource scoring migration proposal that keeps composite risk
  stable while defining an additive `non_tool_risk` path.
- Added beta-feedback-to-fixtures guidance so false positives, false negatives,
  policy gaps, and output-shape issues become regression tests.
- Added stricter reviewed-workstation and approved-server-only CI policy
  examples.
- Added golden output-contract snapshot coverage for representative JSON and
  SARIF report shapes.

### Changed

- Refreshed README, roadmap, beta readiness, output contract, adoption, and
  security-review docs for the stable-readiness lane.

## [1.0.0b2] - 2026-05-09

### Added

- Added an adoption guide with local review, team CI, GitHub code scanning, and
  pin-baseline workflows.
- Added beta security review notes covering config discovery, connected scan
  boundaries, redaction, AI-output handling, and LLM-mode risks.
- Added a beta feedback issue template for false positives, missing detections,
  SARIF/JSON feedback, policy requests, and pinning workflow friction.
- Expanded the real-world validation corpus with AWS S3, Docker, email, Google
  Drive, and Kubernetes server shapes.
- Added prompt/resource calibration tests for remote resource schemes and risky
  prompt arguments.
- Added pin lifecycle regression tests for intentionally cleared servers and
  renamed tools.

### Changed

- Added tool target metadata to JSON/SARIF permission and drift findings for
  consistency with prompt/resource findings.
- Classified common remote resource URI schemes such as `s3://`,
  `postgres://`, `github://`, and `ws://` as network capabilities.
- Clarified output-contract compatibility rules and the prompt/resource scoring
  calibration bar.

## [1.0.0b1] - 2026-05-09

### Added

- Added beta readiness documentation with the release bar, current limitations,
  and verifier checklist.
- Added dedicated pin maintenance guidance for reviewed refreshes and
  intentionally removed servers.
- Added a prompt/resource scoring boundary note that documents why non-tool
  findings are reportable and policy-gatable but do not yet affect composite
  risk.
- Added the real-world MCP server validation corpus to the pytest suite.

### Changed

- Bumped package metadata from alpha to beta.
- Updated CLI help, README, roadmap, and SECURITY wording to match prompt and
  resource injection analysis.

## [1.0.0a6] - 2026-05-09

### Added

- Extended `--inject-check` to inspect prompt and resource text in addition to
  tool names and descriptions.
- Added target metadata to injection findings so JSON and SARIF identify
  whether a finding came from a tool, prompt, or resource.
- Added policy gates for required pin coverage, separate permission/injection/
  capability thresholds, and per-server threshold overrides.
- Added `mcp-audit pin --refresh <server> --json` for automation-friendly
  refresh review output.
- Added CI examples and additional output-contract fixtures for failed,
  config-only, policy, and prompt/resource report shapes.

### Changed

- Improved resource capability classification with parsed URI scheme, host,
  path, and template-variable signals.
- Refreshed README, roadmap, SECURITY, output contract, and policy examples for
  the richer prompt/resource and policy behavior.

## [1.0.0a5] - 2026-05-09

### Added

- Added `mcp-audit pin --refresh <server>` as a dry-run review for one server's
  pin drift before rotating its baseline.
- Added `mcp-audit pin --refresh <server> --apply` to refresh a reviewed
  server baseline explicitly.

### Changed

- Updated pin workflow docs so expected MCP server upgrades can be reviewed
  before any pin file writes happen.

## [1.0.0a4] - 2026-05-09

### Added

- Expanded `mcp-audit pin --status` into a baseline review command with server
  counts, total pinned tools, pin ages, and `--json` output.
- Added a release checklist covering verifier, build, publish, and clean-install
  smoke checks.

### Changed

- Refreshed README, SECURITY, and roadmap release notes for the published
  `mcp-permission-audit` alpha.

## [1.0.0a3] - 2026-05-09

### Fixed

- Added the documented `mcp-audit --version` command and aligned package
  version reporting with the renamed PyPI distribution.

## [1.0.0a2] - 2026-05-09

### Changed

- Renamed the PyPI distribution to `mcp-permission-audit` after the
  `mcp-audit` project name was found to be unavailable on PyPI.
- Kept the installed CLI command as `mcp-audit` to preserve user workflows,
  examples, MCP server config entries, and pin-file paths.

### Added
- Prompt and resource inventory now produces permission findings for risky
  arguments, URI schemes, and metadata, with terminal, JSON, SARIF, and policy
  gate coverage.
- Policy gates now support server allowlists, per-server risk limits,
  per-server denied permissions, and starter policy examples.
- SARIF output now includes tool schema drift and policy gate violations, backed
  by a documented output contract and compatibility fixture.

## [1.0.0a1] - 2026-05-09

First public alpha. Behavior and public CLI surface are stable enough to audit
real workstations; API surface may still shift before the `1.0.0` stable cut.

### Added
- Permission and prompt-injection findings now carry stable rule metadata:
  rule IDs, severity, title, description, and suggested remediation in JSON,
  with richer SARIF rule metadata and stable fingerprints.
- Added a shared redaction layer for terminal, JSON, SARIF, and connection
  error output so likely credential values are masked consistently.
- `scan --skip-connect` now performs deeper config-only risk inference for
  declared HTTP/SSE endpoints, shell wrappers, package runners, remote URLs,
  destructive shell patterns, and credential-like env key names.
- Tool schema drift findings now include plain-language summaries, changed
  field hints, and suggested remediation in terminal and JSON reports.
- `scan --policy` evaluates local YAML policy gates for severity thresholds,
  denied permission categories, drift findings, and max server risk.
- Connected scans now inventory MCP prompts and resources in addition to tools,
  with JSON and terminal counts for broader server capability coverage.

### Fixed
- `mcp-audit pin` now connects to MCP servers before writing schema pins, so
  drift baselines contain real tool schemas instead of empty skip-connect scans.
- The MCP server `get_injection_findings` tool now runs a connected scan with
  injection checks enabled before returning findings.
- Removed the case-conflicting duplicate pull request template from `.github/`.

### Changed
- README, SECURITY, and CONTRIBUTING now make first-run and verification
  expectations clearer: `discover` is the safest first command, `--skip-connect`
  is the config-only scan mode, `pin` intentionally connects to servers, and the
  canonical verifier is `uv run pytest`, `uv run ruff check`, `uv run mypy src`.
- Pin files now keep reviewable tool metadata snapshots next to the SHA256 hash
  so drift reports can identify description and input-schema changes.
- IMPLEMENTATION-ROADMAP now reflects the current codebase, trust boundaries,
  verification contract, and post-Phase-1 expansion priorities.
- CI now runs on common maintenance branch prefixes, including `codex/**`.
- Updated security and project notes to state the current scan trust boundary:
  standard scans enumerate live MCP tool metadata, while `--skip-connect` is the
  config-only mode.

### Security
- Locked dependency upgrades for the alpha release:
  `cryptography` → 46.0.7 (buffer overflow on non-contiguous buffers,
  GHSA-p423-j2cm-9vmq), `pytest` → 9.0.3 (vulnerable tmpdir handling,
  GHSA-6w46-j5rx-g56g), `python-multipart` → 0.0.26 (DoS via large
  multipart preamble/epilogue, GHSA-mj87-hwqh-73pj), `python-multipart`
  → 0.0.27 (multipart header limits), and `pygments` → 2.20.0 (ReDoS in
  GUID matching, GHSA-5239-wwwm-4pmq).

### Changed
- README: corrected feature and CLI claims to match v0.3 code — permission
  categories listed as the actual six (`file_read`, `file_write`, `network`,
  `shell_execution`, `destructive`, `exfiltration`); risk-score description
  replaced with the real per-category weighted-sum formula; drift workflow
  documented via `mcp-audit pin` / `scan --pin-check` (replacing the
  `baseline save`/`diff` shorthand); client list expanded to include VSCode
  and Windsurf; scan filter flag corrected to `--clients`; pin storage path
  corrected to `~/.mcp-audit-pins.yaml`; MCP SDK floor bumped to `1.27+`;
  SARIF 2.1.0, `--inject-check`, `--llm-analysis`, and `mcp-audit[watch]`
  extra added to the usage examples.

## [0.3.0] - 2025-01-01

### Added
- Watch mode (`--watch`) for continuous re-auditing via `watchfiles`
- Optional LLM-assisted permission classification via `anthropic` optional dependency (`--llm-analysis`)
- Schema drift detection across MCP server capability declarations through `mcp-audit pin` and `scan --pin-check`
- SARIF 2.1.0 export support
- Support for Python 3.13

### Changed
- Improved prompt injection scoring to detect multi-turn injection patterns
- Risk score breakdown now includes per-dimension contribution weights

### Fixed
- JSON5 config parsing for Claude Desktop configs with trailing commas
- Connector timeout handling on slow MCP server startup

## [0.2.0] - 2024-11-01

### Added
- Prompt injection threat analysis across tool names and descriptions
- Permission risk scoring
- Rich terminal output with color-coded risk levels
- JSON output for CI pipeline integration
- Support for Cursor, Windsurf, and VS Code MCP config locations

### Changed
- Redesigned CLI using Click for composable subcommands
- Risk scoring model updated to weight filesystem and shell access higher

### Fixed
- Config discovery on Windows paths with spaces
- Graceful degradation when an MCP server binary is not found

## [0.1.0] - 2024-09-15

### Added
- Initial release
- MCP config discovery for Claude Desktop (`claude_desktop_config.json`)
- Permission enumeration: filesystem paths, environment variable exposure, network access
- Risk score output with pass/warn/fail thresholds
- `mcp-audit` CLI entry point

[Unreleased]: https://github.com/saagpatel/MCPAudit/compare/v4.2.2...HEAD
[4.2.2]: https://github.com/saagpatel/MCPAudit/compare/v4.2.1...v4.2.2
[4.2.1]: https://github.com/saagpatel/MCPAudit/compare/v4.2.0...v4.2.1
[4.2.0]: https://github.com/saagpatel/MCPAudit/compare/v4.1.1...v4.2.0
[4.1.1]: https://github.com/saagpatel/MCPAudit/compare/v4.1.0...v4.1.1
[4.1.0]: https://github.com/saagpatel/MCPAudit/compare/v4.0.0...v4.1.0
[4.0.0]: https://github.com/saagpatel/MCPAudit/compare/v3.0.0...v4.0.0
[3.0.0]: https://github.com/saagpatel/MCPAudit/compare/v2.12.0...v3.0.0
[2.12.0]: https://github.com/saagpatel/MCPAudit/compare/v2.11.0...v2.12.0
[2.11.0]: https://github.com/saagpatel/MCPAudit/compare/v2.10.1...v2.11.0
[2.10.1]: https://github.com/saagpatel/MCPAudit/compare/v2.10.0...v2.10.1
[2.10.0]: https://github.com/saagpatel/MCPAudit/compare/v2.9.0...v2.10.0
[2.9.0]: https://github.com/saagpatel/MCPAudit/compare/v2.8.1...v2.9.0
[2.8.1]: https://github.com/saagpatel/MCPAudit/compare/v2.8.0...v2.8.1
[2.8.0]: https://github.com/saagpatel/MCPAudit/compare/v2.7.0...v2.8.0
[2.7.0]: https://github.com/saagpatel/MCPAudit/compare/v2.6.0...v2.7.0
[2.6.0]: https://github.com/saagpatel/MCPAudit/compare/v2.5.0...v2.6.0
[2.5.0]: https://github.com/saagpatel/MCPAudit/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/saagpatel/MCPAudit/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/saagpatel/MCPAudit/compare/v2.2.1...v2.3.0
[2.2.1]: https://github.com/saagpatel/MCPAudit/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/saagpatel/MCPAudit/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/saagpatel/MCPAudit/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/saagpatel/MCPAudit/compare/v1.13.1...v2.0.0
[1.13.1]: https://github.com/saagpatel/MCPAudit/compare/v1.13.0...v1.13.1
[1.13.0]: https://github.com/saagpatel/MCPAudit/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/saagpatel/MCPAudit/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/saagpatel/MCPAudit/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/saagpatel/MCPAudit/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/saagpatel/MCPAudit/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/saagpatel/MCPAudit/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/saagpatel/MCPAudit/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/saagpatel/MCPAudit/compare/v1.5.5...v1.6.0
[1.5.5]: https://github.com/saagpatel/MCPAudit/compare/v1.5.4...v1.5.5
[1.5.4]: https://github.com/saagpatel/MCPAudit/compare/v1.5.3...v1.5.4
[1.5.3]: https://github.com/saagpatel/MCPAudit/compare/v1.5.2...v1.5.3
[1.5.2]: https://github.com/saagpatel/MCPAudit/compare/v1.5.1...v1.5.2
[1.5.1]: https://github.com/saagpatel/MCPAudit/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/saagpatel/MCPAudit/compare/v1.4.3...v1.5.0
[1.4.3]: https://github.com/saagpatel/MCPAudit/compare/v1.4.2...v1.4.3
[1.4.2]: https://github.com/saagpatel/MCPAudit/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/saagpatel/MCPAudit/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/saagpatel/MCPAudit/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/saagpatel/MCPAudit/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/saagpatel/MCPAudit/compare/v1.1.4...v1.2.0
[1.1.4]: https://github.com/saagpatel/MCPAudit/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/saagpatel/MCPAudit/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/saagpatel/MCPAudit/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/saagpatel/MCPAudit/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/saagpatel/MCPAudit/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/saagpatel/MCPAudit/compare/v1.0.0rc1...v1.0.0
[1.0.0rc1]: https://github.com/saagpatel/MCPAudit/compare/v1.0.0b3...v1.0.0rc1
[1.0.0b3]: https://github.com/saagpatel/MCPAudit/compare/v1.0.0b2...v1.0.0b3
[1.0.0b2]: https://github.com/saagpatel/MCPAudit/compare/v1.0.0b1...v1.0.0b2
[1.0.0b1]: https://github.com/saagpatel/MCPAudit/compare/v1.0.0a6...v1.0.0b1
[1.0.0a6]: https://github.com/saagpatel/MCPAudit/compare/v1.0.0a5...v1.0.0a6
[1.0.0a5]: https://github.com/saagpatel/MCPAudit/compare/v1.0.0a4...v1.0.0a5
[1.0.0a4]: https://github.com/saagpatel/MCPAudit/compare/v1.0.0a3...v1.0.0a4
[1.0.0a3]: https://github.com/saagpatel/MCPAudit/compare/v1.0.0a2...v1.0.0a3
[1.0.0a2]: https://github.com/saagpatel/MCPAudit/compare/v1.0.0a1...v1.0.0a2
[1.0.0a1]: https://github.com/saagpatel/MCPAudit/compare/v0.3.0...v1.0.0a1
[0.3.0]: https://github.com/saagpatel/MCPAudit/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/saagpatel/MCPAudit/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/saagpatel/MCPAudit/releases/tag/v0.1.0
