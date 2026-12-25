# What the update changed: `trust-diff` and `local:`

> **Experimental**, like `trust`. Read the limits first.
>
> - **A clean result is not proof of safety.** It means these runs, with made-up
>   inputs and only the tools declared read-only, showed nothing new.
> - Only tools labelled read only are called. A tool with no label is never run,
>   so most servers show a thin page. Every page says how many tools ran in each
>   version.
> - The label is never used to skip a check. If a tool labelled read only writes
>   a file, the box records the write.
> - File reads are not recorded. Delayed or conditional behaviour may not show up
>   in one short session.
> - A server that needs an account or real keys is not run. It gets a grey row
>   with the reason. Whether a server needs keys is known only when its registry
>   entry declares them.
> - Remote servers, TypeScript folders and tools that are not labelled read only
>   are out of scope.
> - Containers are required. With no container app running, nothing starts and
>   the command exits 3.

## trust-diff

```sh
mcp-audit trust-diff npm:@modelcontextprotocol/server-memory 2026.7.1 2026.8.2
mcp-audit trust-diff pypi:some-server 0.3.0 0.4.0 --repeats 3
mcp-audit trust-diff --list servers.txt
```

`servers.txt` holds one `TARGET OLD NEW` per line. `#` starts a comment. At most
20 servers.

Both versions run in the sealed container of `trust`, with the same made-up
inputs. Each version runs `--repeats` times (2 by default), alternating old and
new. The page lists only effects seen in **every** new run and in **no** old run:

- hosts the server tried to reach
- files it wrote
- tools added, removed or changed (text or labels)
- how many tools ran in each version

Random names look like changes, so paths are normalised first: home folders,
temporary folders, hex runs, ids and timestamps. Hosts are lower-cased and order
is ignored.

If one version still differs from itself between runs, those effects are listed
under **Needs review**. They are not a verdict. Look at them yourself. When a run
failed or produced no phases, the page says "Not compared" and gives the reason.

Files written to `--out` (default `./mcp-audit-trust-diff`): `diff.json`,
`diff.html` and every run card under `runs/`.

Exit codes: 0 nothing new, 1 changes or needs-review lines, 3 not compared or no
container.

## local:PATH

```sh
mcp-audit trust local:./my-server
```

Accepts a Python project folder with a `[project]` table in `pyproject.toml` and
a `[project.scripts]` entry. The folder is **copied, never mounted**:

- `.env*`, `.git`, `.venv`, `node_modules`, caches, key and certificate files
  (`*.pem`, `*.key`, `id_*`, ...), `credentials*` and `secrets*` are left out
  and never opened.
- A symlink that leaves the folder refuses the whole run. Other symlinks are
  not copied.
- Dependencies come from `pyproject.toml` as plain names with version limits and
  are installed in the install container with the network on and binary wheels
  only. The project itself is not built. `--allow-install-scripts` allows source
  builds for dependencies.
- The run itself is the same sealed run as for packages: no network, no mounts.
- The command compares a hash of the whole folder before and after and exits 3 if
  it changed.
