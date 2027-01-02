- `pin --pin-file` and the `lab` commands with `--force` no longer replace a settings file of an MCP
  client. Before, `mcp-audit pin --pin-file ~/.claude.json` ended with exit code 0 and had rewritten
  Claude Code's settings as a pin file, and `lab agent-ui scan FILE --json ~/.claude.json --force` put
  a report in their place. Both now end with exit code 2 and leave the file as it is.
- `pin` no longer writes through a link that lies beside the pin file under the name of one of its
  helper files. In a folder that somebody else prepared, such a link could lead to any file of yours.
