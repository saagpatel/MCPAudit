- `pin` takes no settings file of a client as its pin file, whatever it is asked to do, `--status`
  included. It refuses the places that clients are known to use, and names like theirs (the list is
  under 4.2.1). Pins that you already keep under such a name, for example in a `.claude` folder, keep
  working: a file that holds only pins is recognized. A new pin file directly in a `.claude`, `.codex`,
  `.cursor` or `.vscode` folder needs a name that ends in `.yaml` or `.yml`.
- `pin` stops with exit code 1 if the lock file beside the pin file is a link or can't be opened.
