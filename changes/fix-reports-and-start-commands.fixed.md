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
