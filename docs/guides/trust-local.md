# A folder of your own: `trust local:PATH`

> **Not released yet.** The code is in the source, but no release offers it:
> `mcp-audit trust` ends with "No such command". This guide describes the plan.

```sh
mcp-audit trust local:./my-server
```

Accepts a Python project folder with a `[project]` table in `pyproject.toml` and
either a `[project.scripts]` entry or a top-level `server.py` that defines a FastMCP
object named `mcp` (the layout mcpforge writes). The folder is **copied, never
mounted**. If no script is named like the project, one with `mcp` or `server` in its name
is started, else the first by name.

- `.env*`, `.git`, `.venv*`, any folder with a `pyvenv.cfg`, `node_modules`, caches,
  `*.env`, key files (`*.pem`, `*.key`, `id_ed25519`, ...), settings folders of agents and
  editors (`.claude`, `.cursor`, `.vscode`, ...), `.mcp.json`, and files or folders
  with a word such as `credentials`, `secret`, `token`, `password` or `api_key` in their
  name (`.secrets.toml`, `google_token.json`) are left out and never opened. Kept are
  Python modules (`secrets.py`), Python packages, and texts, code or pictures
  (`token-guide.md`), unless the name begins with `credential`, `secret`, `client_secret`
  or `service_account` or is nothing but such a word (`passwords.md`). From a package that is called just
  `secrets` or the like only the `.py` files are copied.
- **Only names are looked at.** A key in a source file, or in a file with an ordinary
  name, is copied with it. It stays in the sealed run, which has no network.
- The card names the first 20 files and folders that were left out and counts the rest.
- A symlink that leaves the folder refuses the whole run. Other symlinks are
  not copied.
- Dependencies come from `pyproject.toml` as plain names with version limits and
  are installed in the install container with the network on and binary wheels
  only. They come from PyPI, and the lock file is not used, so versions can differ from
  yours. A dependency with another source, another package index (uv, Poetry, PDM) or a
  dynamic dependency list refuses the run. The project itself is not built or installed,
  so a server that asks for its own installed version at start cannot run here.
  `--allow-install-scripts` allows source builds for dependencies.
- Proxy settings are not passed into any container, so an install behind a proxy can fail.
- The run itself is the same sealed run as for packages: no network, no mounts.
- Files are opened relative to directory handles with no-follow flags, so a link
  swapped in during the copy cannot lead outside the folder.
- The dependency list goes into the install container first. The project copy goes in
  only after the install has finished, so no install step can read it.
- The command compares a hash of the whole folder before and after (files with secret
  names are compared by size and times, never opened) and exits 3 if it changed. It
  refuses an output folder inside the project; from within your project, use `--out`
  with a folder elsewhere.
