# What the update changed: `trust-diff`

> **Not released yet.** The code is in the source, but no release offers it:
> `mcp-audit trust-diff` and `mcp-audit trust` end with "No such command".
> This guide describes the plan.
>
> **Experimental**, like `trust`. Read the limits first.
>
> - **A clean result is not proof of safety.** It means these runs, with made-up
>   inputs and only the tools declared read-only (plus any `--safe-tool`), showed
>   nothing new.
> - A tool with no read-only label is not called unless you name it with
>   `--safe-tool`, so most servers show a thin page. Every page says how many tools
>   ran in each version.
> - The label is never used to skip a check. If a tool labelled read only writes
>   a file, the box records the write.
> - File reads are not recorded. Delayed or conditional behaviour may not show up
>   in one short session.
> - A server that needs an account or real keys is not run. It gets a grey row
>   with the reason. Whether it needs them is known only from the settings that its
>   registry entry declares, and their names. A secret that is passed as an argument is
>   not noticed; such a server runs with a made-up value.
> - Remote servers are out of scope. A registry entry that is only a remote server is
>   not contacted; it gets a grey row.
> - Prompts, resources and tool results are not compared.
> - A file that was written during the run and rewritten while the server stops is
>   not seen as written twice. New files made while it stops are seen.
> - Containers are required. With no container app running, nothing starts and
>   the command exits 3.

## trust-diff

```sh
mcp-audit trust-diff npm:@modelcontextprotocol/server-memory 2026.7.4 2026.8.31
mcp-audit trust-diff npm:@modelcontextprotocol/server-memory 2026.7.4 2026.8.31 --repeats 3
mcp-audit trust-diff --list servers.txt
```

`servers.txt` holds one `TARGET OLD NEW` per line. `#` starts a comment. At most
20 servers.

Both versions run in the sealed container of `trust`, with the same made-up
inputs. Each version runs `--repeats` times (2 by default), alternating old and
new. The page lists only effects seen in **every** new run and in **no** old run:

- hosts the server tried to reach
- files it wrote, and folders where it created files and removed them again
- npm install scripts it now declares (by name; what they do is not recorded)
- tools added, removed or changed (any field of the definition)
- how many tools ran in each version

Random names look like changes, so paths are normalised first: home folders,
names made by Python's `tempfile`, hex runs, ids and timestamps. Hosts are lower-cased
and order is ignored. Several names that become the same after this count as one.

Under **Not looked at** the page says what the runs could not compare: a version in
which no tool call worked, or a tool that was called in the old version but not in the
new one. When a tool was not called in the old version, its effects are still listed as
changes, with a note that the old version was not watched there.

If one version still differs from itself between runs, those effects are listed
under **Needs review**. They are not a verdict. Look at them yourself.

Files written to `--out` (default `./mcp-audit-trust-diff`): `diff.json`,
`diff.html` and every run card, such as `01-NAME-old-1.json`. An earlier `diff.json` and
`diff.html` in that folder are removed when a run starts; other earlier cards stay,
unless a new one has the same name.

A run in which something could not be observed is never compared: the page says "Not
compared" with the reasons that `trust` gives. That includes a call without a usable
answer, and a run in which every call failed. If only some calls returned an error, each
is shown as a line and not counted as having run.

Exit codes: 0 nothing new and everything compared, 1 changes or needs-review lines,
3 no change was seen but something was not compared (a run that was not whole, no working tool
call, a server that was not run, or no container app). A list that mixes a clean
server with a server that was not run exits 3, so a clean exit never hides a gap.
It is also 3
when a file could not be written. 2 means that an argument or the output folder was
refused, 130 that it was stopped with Ctrl-C.
