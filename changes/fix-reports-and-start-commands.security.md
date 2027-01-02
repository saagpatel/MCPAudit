- If an option was written with an empty `=` (`--api-key=`) and its value followed as the next
  word, MCPAudit named that word as the package source, and `pin` with `--verify-artifacts` or
  `--download-artifacts` could ask a package registry for it.
- `discover` showed secrets that stood in the start command of a server.
- Long GitHub app tokens, age secret keys and Google API keys are now recognized by their shape.
- Still shown, as before: the word after a secret option written with an empty `=` (in the
  arguments that `discover --verbose` lists, in scan reports and in saved pins), a token given as
  a query item without a name (`?<token>`), a key in the path of an address, and in the `args`
  field the value of an option this version can't read.
