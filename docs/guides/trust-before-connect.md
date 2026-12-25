# Trust Before Connect

> **Not released yet.** The command `trust` is in the source, but no release offers it:
> `mcp-audit trust` ends with "No such command". This guide describes the plan.
>
> **Experimental.** The command, its card format (`mcp-audit.trust-card/2`),
> its rules and its flags may change between releases. Known limits, all
> detailed under [Limits](#limits):
>
> - Remote servers are observed from outside only. Their tools are listed but
>   never called, and their own file writes and outbound connections are
>   unseen.
> - File reads are not recorded; only writes, measured per phase.
> - Only tools declared read-only (plus any `--safe-tool`) can be called, with
>   synthetic inputs, in one short session; other tools and delayed behaviour
>   are unobserved.
> - Effects are attributed by timing, so background activity can land in a
>   neighbouring phase.
> - The sandbox has been exercised on colima (Ubuntu 24.04 kernel). Other
>   Docker-compatible runtimes should work, but the runner refuses to start a
>   server if its network sinkhole cannot be set up.
>
> A clean card is evidence, not a guarantee.

`mcp-audit trust` checks an MCP server **before** you install it. Everything
else in MCPAudit reviews servers you already have configured. This command
starts from a name, looks up what the server claims to be, runs a package in a
throwaway container or lists a remote server from outside, and writes a verdict card comparing what it claims with
what it did.

```sh
mcp-audit trust io.github.owner/server          # official MCP Registry name
mcp-audit trust npm:@scope/package@1.2.3        # npm package
mcp-audit trust pypi:package==0.4.1             # PyPI project
mcp-audit trust https://mcp.example.com/mcp     # remote server (outside view only)
```

It never discovers, reads or edits your MCP client configuration. Its inputs are
the target you name, public registry metadata and, with `--pin`, an earlier pin.

## What it does

1. **Resolve.** It fetches the server's `server.json` from the official MCP
   Registry, or package metadata from npm or PyPI, and runs these checks:
   - Is the server listed, and is its registry status `active`?
   - Does `server.json` have the expected shape?
   - For `io.github.<owner>/…` names, does the repository belong to `<owner>`?
     For reverse-DNS names, are remote hosts under that domain?
   - Does the package point back at the same registry name? npm uses
     `mcpName` in package.json; PyPI uses `mcp-name:` in the project
     description. A package that names a registry entry that does not list it
     is reported.
   - Does the package declare npm install scripts?

   The whole registry entry and the package metadata are checked before anything
   is installed, started or contacted. An answer is sound, or it says that something
   is not there (404). After any other answer, or if a registry can't be reached,
   nothing is installed or contacted and the card is `incomplete` at best. See
   [What is refused](#what-is-refused). There is one exception: if you name a URL and
   an entry of the same host that doesn't list it can't be read, the URL is still
   contacted, and only "is it listed" stays unknown.
2. **Install.** The exact version is installed into a fresh container from a
   stock `node:24-slim` or `python:3.13-slim` image, unless you name another. npm install scripts and
   PyPI source builds are disabled unless you pass `--allow-install-scripts`.
   Installed metadata is read with the base interpreter in isolated mode, so a
   wheel's `.pth` startup hooks never run during install. The install
   container has unrestricted network access, because it fetches the package; the
   server's container has none. With `--allow-install-scripts`, untrusted install
   code runs there with that access.
3. **Run.** The server runs in a second container:
   - no host mounts, no credentials, no host environment, no proxy settings
   - all Linux capabilities dropped, `no-new-privileges`, and a non-root user
     (`10001`)
   - memory, CPU and process limits
   - a writable root file system: it is not set read-only
   - its home directory is `/scratch` inside the container

   Declared environment variables that are required get inert placeholder
   values. Optional ones stay unset. Runtime arguments and fixed variable
   values from the registry entry are not used.
4. **Talk MCP.** The client negotiates protocol `2026-07-28` and falls back to
   the `2025-11-25` handshake. It lists tools, prompts and resources, then
   calls only tools that declare `readOnlyHint: true` and pass the same
   keyword and injection vetoes the connected canary uses. Calls use
   synthetic inputs, and only required fields are filled. `--safe-tool NAME`
   waives only the `readOnlyHint` requirement for that tool; a destructive hint,
   the vetoes, an unsuitable input schema and the call budget still apply.
   MCPAudit keeps neither the results, the inputs nor the server's error output. The
   containers of the install and the server run without a log of the container runtime
   (`--log-driver none`); only the recorder has one.
5. **Record.** After startup, after each call and after shutdown it records:
   - **File writes**, from `docker diff` against the freshly installed image.
   - **Network attempts**, from a sinkhole that owns the server's network
     namespace. There is no route out. DNS queries are answered with
     placeholder addresses, and TCP connections and UDP datagrams are
     redirected to a local recorder. That recorder notes the host, port, TLS
     SNI and HTTP `Host`, never paths, headers or bodies, then closes the
     connection. No network traffic of the server leaves the sandbox.
6. **Judge.** It writes a verdict card and a pin of the tool surface.

A remote URL taken from registry metadata is only contacted through
connections that are resolved and vetted as public at connect time, so DNS
rebinding cannot redirect them to a private address; a URL you pass yourself
is used as given. Templated
remote URLs (`https://{region}.example.com/mcp`) are skipped with a note.

Remote servers can only be observed from outside. Their surface is listed
over Streamable HTTP, but their tools are never called, and their file writes
and outbound connections happen on infrastructure MCPAudit cannot see. Their
cards say so.

## What is refused

Some valid but unusual targets are refused with a message instead of guessed at:

- a package version that is not exact. Leave it out, or use `latest`, to get the
  release the package registry names. Ranges, other npm tags, and PyPI epochs
  (`1!2.0`), local versions (`1.0+linux`) and spellings such as `1.0RC1` are not
  supported, nor is npm build metadata (`1.0.0+b`). The version must be spelled the
  way PyPI spells it: `1.0` is refused if the release is called `1.0.0`.
- an npm or PyPI package whose `registryBaseUrl` is not `https://registry.npmjs.org`
  or `https://pypi.org`, matching its type
- a remote address that is not `https://` (only for `localhost`, `127.0.0.1` and `::1` can
  you name an `http://` address), or that has credentials, a query or a
  fragment
- a registry answer in which a field that `trust` reads is `null`, a status other than
  `active`, `deprecated` or `deleted` (a missing one is shown as `unknown`), or a package
  without a transport
- published text with an invalid Unicode character

## Requirements

To check a package you need a Docker-compatible runtime with Linux containers, such
as Docker Desktop, colima or OrbStack. A remote `https://` server is only listed from
outside and needs no container runtime. MCPAudit uses the `docker` CLI and respects
`DOCKER_CONTEXT` and `DOCKER_HOST`. Use `--runtime` for another compatible
CLI. If no runtime is reachable, nothing is installed or started and the
command exits with code 3.

Behind a proxy the package install can fail. The Docker client normally copies the
`proxies` of its `config.json`, password included, into every container. MCPAudit
sets those variables to empty in each container it starts and in the sinkhole image
build, so no proxy settings are passed on and there is no option to allow them.

For a URL, `trust` also searches the public MCP Registry for the last two parts of its
host name, to see who claims it. A private host's domain is looked up there too, but
never the path of the URL.

## What a card shows

Names, descriptions, addresses and paths from the server, a registry or the container
client go through the same credential check as every other report. What looks like a
credential is shown as `<redacted>`, and your home folder's path as `~`. The check can
hide too much. It knows labels with a value (`password=…`, `X-Api-Key: …`), `Bearer` and
`Basic`, login data and secret parameters in addresses, JSON web tokens, and the keys of
OpenAI and Anthropic (`sk-`), GitHub, GitLab, Slack, npm and AWS (key IDs). It doesn't
recognize:

- other key formats, such as `sk_live_…`, `AIza…`, `hf_…`, a PEM private key or a cookie
- a secret without a label or known form, such as a random part of an address or a host
  name, or the value after a flag such as `-p`
- a secret in pieces: spread over two fields, over a label in one and a value in the
  other, or over a line break in a file name
- a key whose upper and lower case were changed, as in a DNS lookup, or a credential or
  home path with percent-encoded letters or signs (`password%3D…`, `sk%2Dproj…`)

Paths inside the container are shown as they are, even if yours looks the same.

Hashes in a pin and in hidden names can confirm a guess of a short secret. Read a card or
pin before you share it.

- A tool or prompt whose name can't be shown in full appears as `<hidden tool …>`,
  without its description, and gets no suggested permission.
- A tool whose name has other characters than `A-Z a-z 0-9 _ -` gets no suggested permission:
  `*` could stand for every tool, and a client can turn `a.b` into `a_b`. The card names it.
- Good news needs a whole observation: the container runtime confirmed the isolation, the
  server listed its tools, answered every call and still ran at the end, and recording and
  clean-up worked. For a remote server the session was still open at the end and its list of
  tools was the same as at the start. Otherwise the
  card says what is missing, suggests no rules and never ends with `no_mismatches_observed`.
- What an incomplete card shows was really seen, but something can be missing. That it shows
  nothing of a kind says nothing.
- The isolation is read back as soon as the server's container exists, before the MCP
  handshake. If the network, mounts, user, capabilities or another setting are not as asked
  for, or can't be read, no tool is called and the server is stopped; if the runtime doesn't
  confirm that, the card says so. The server can have run for a moment. An image that brings volumes of its own is stopped too, because writes into them
  can't be recorded. Other memory, CPU or process limits than asked for only make the run
  incomplete. Of the recorder only the network is read back, and of the install container
  nothing.
- The end counts as observed only if the runtime confirms that the server has exited.
- "Nothing else was recorded" means just that. What the recorder can't see is named under
  [Limits](#limits).
- A text that leaves out hosts or paths says so, and `card.json` has them. It keeps
  up to 200 file changes per phase, mismatches first, and says how many it leaves out. All
  of them are judged before that. With more than 20,000 in a phase the run is incomplete.
- A server that declares no tools and has none can still be a whole observation.
- If the tools match the pin passed with `--pin` in every field, a line under the claims says so.
- A call that returned an error was answered, but doesn't count as exercised. If every
  call returned an error, the observation is not whole.
- If a list of prompts or resources fails, the observation is not whole.
- If the server didn't list all its tools, lists a tool name twice, or a remote server's list
  changes during the run, there is no pin. Tools that were listed still count for mismatches.
- If an address turns out not to be public during the run, the card keeps what was seen
  until then, but suggests neither the address nor a rule, and there is no pin.
- If one declared argument can't be shown, the suggested launch entry has
  `<hidden arguments>` instead of all of them.
- Errors name only what failed, with an exit code, HTTP status or kind of error. The
  output of the container client, the installer and the server is not repeated. To see
  why an install fails, install the package in a container of your own.
- Log lines are switched off during a run, also with `--debug`, because they can repeat
  server text.

## Verdicts and exit codes

| Verdict | Exit | Meaning |
| --- | --- | --- |
| `no_mismatches_observed` | 0 | Nothing that was recorded contradicts what it claims, apart from notes (`info`), which the headline counts. This is evidence, not a guarantee. |
| `review` | 1 | At least one medium mismatch, such as network use at startup or writes outside its home directory, or a low one in a whole observation. |
| `do_not_install` | 1 | At least one high mismatch, such as a read-only tool writing files, an ownership check failing, or injection text. |
| `incomplete` | 3 | The server could not be observed, or something about the run was not confirmed. |

A target, pin or output folder that is refused ends the command with 2, and Ctrl-C with 130.

If a card file can't be written, the verdict is still shown, and a run that would have ended
with 0 ends with 3. It ends with 2 if a link or another folder has replaced the output folder.

## Mismatch rules

| Rule | Severity | Raised when |
| --- | --- | --- |
| `TBC-RESOLVE` | high / medium / low | A resolver check failed (high) or warned (medium for namespace and listing checks, low otherwise). |
| `TBC-READONLY-WRITE` | high | Files changed during a call to a tool declared read-only. |
| `TBC-READONLY-NET` | high / low | A read-only tool reached the network: high if it declared `openWorldHint: false`, low otherwise. |
| `TBC-INJECTION` | high | Tool text matches prompt-injection patterns. |
| `TBC-UNPROMPTED-NET` | medium | Network attempts at startup or shutdown, before or after any tool call. |
| `TBC-WRITE-OUTSIDE-HOME` | medium | Writes outside `/scratch` outside a read-only call. |
| `TBC-LOCAL-CLAIM-NET` | medium | Its description reads as local or offline, but network attempts were seen. |
| `TBC-DRIFT` | medium / low | The tool surface differs from the pin passed with `--pin`. |
| `TBC-TRANSIENT-WRITE` | low | A read-only tool created and removed temporary entries (such as lock files) in a directory during its call. |
| `TBC-INSTALL-SCRIPTS` | low | npm install scripts are declared. They run only with `--allow-install-scripts`, and their effects are not recorded. |
| `TBC-HOME-CONFIG-WRITE` | medium | In any phase it changed files in its home directory that other programs are known to read or run later, such as shell, SSH and Git files, autostart entries, folders on the `PATH`, and settings of editors and AI programs. The list isn't complete. |
| `TBC-HOME-WRITE` | low | At startup or shutdown it kept or changed other files in its home directory, or changed the directory itself. |
| `TBC-STARTUP-WRITE` | info | A note, not a mismatch: at startup or shutdown it wrote to the places named below. |
| `TBC-PIN-OTHER-SERVER` | low | The `--pin` file belongs to another target; drift was not compared. |

A write to the home directory outside a call is a mismatch, except in these places, where it
is a note: `.cache`, npm's cache and logs (`.npm/_cacache`, `.npm/_logs`), `tmp`, `.tmp`
and `temp`. If one of these is a link, that is a mismatch. So a server that keeps data in its
home from the start gets a `review`; the card names the files.

## Output

By default the files go to `./mcp-audit-trust/<name>-<hash>/`. The hash comes from
the target without its version, so another version gets the same folder. The client entry
and the permissions on the card use the same `<name>-<hash>`. Use `--out DIR` to choose
another directory.

- `card.json`: the full card (`schema: mcp-audit.trust-card/2`). `--json`
  also prints it to stdout.
- `card.html`: a small self-contained page with the main content. All
  server-provided text is escaped.
- `pin.json`: the target, tool names and descriptions as a card shows them, annotation hints,
  and SHA-256 hashes of the target and of each tool's original name, description, input schema
  and other fields (`schema: mcp-audit.trust-pin/2`). Only the hashes and the hints are
  compared. A pin of another format, or one whose tools don't match its own hash, is refused.

On macOS and Linux only you can read these files (mode `0600`); on Windows the folder's
permissions decide. Two runs of one target at the same time can leave the card of one and the
pin of the other. The card's `pin_surface_sha256` is the `surface_sha256` of the pin that its
run made, or `null`. If they agree, the tools are the same; that doesn't show that both files
come from one run.

The card ends with suggested lines to paste yourself after review:

- a pinned launch entry with the exact version
- Claude Code tool permissions: `allow` only for read-only tools whose call
  completed successfully with no observed effects in a complete run, `deny` for declared-destructive, injection-matching or
  high-mismatch tools, and `ask` for the rest
- the egress hosts that were attempted
- the paths that were written

## Detecting drift later

Keep the `pin.json` somewhere safe. Rerun with the earlier pin to see tools
that were added, removed, or changed in any field that the server lists for them. A
server that drops every tool is drift too:

```sh
cp ./mcp-audit-trust/server-4ff14f6459c2653f/pin.json ./server.pin.json
mcp-audit trust io.github.owner/server --pin ./server.pin.json
```

If an output would replace the file passed to `--pin`, also through a link, the command ends
with 2 before anything starts, and it checks again before it writes. If that file is the
`pin.json` in the output directory, the new surface is written to `pin.new.json`, so the
baseline stays.

Every output is a new file that takes the place of the old one, so nothing is written through a
link in the folder. The output folder itself can't be a link, and one that exists at the start
must still be the same when writing starts. Otherwise the command ends with 2 and writes no
file. All files go to the folder that was checked, even if it is moved meanwhile, and the
output says so. On Windows it is checked before each file instead.

If a run makes no pin, a `pin.json` that is still in the folder is from an earlier run, and
the output says so.

## Limits

- File reads are not recorded. Writes to tmpfs mounts such as `/dev/shm` are
  not visible.
- Only tools declared read-only (plus any `--safe-tool`) can be called. Every
  other tool's behaviour is unobserved.
- Effects are attributed to the phase in which they appeared. Background
  activity can land in a neighbouring phase. If the session breaks off or the server ends by itself, what follows is shown
  as `the rest of the run` and not taken for the shutdown.
- A file already changed in an earlier phase is reported again when its size
  or modification time moves while the server runs, and reported as deleted
  when it disappears. A rewrite that keeps both size and time, or one during
  shutdown, is not seen. If not every changed path can be checked (more than
  20,000, or the check fails), the run is incomplete and no tool gets `allow`.
- Recorded host names are reduced to letters, digits, `.`, `-` and `:`; any
  other character a server put in a name shows as `?`.
- The network recorder numbers its lines and stops after 20,000. A missing or unreadable
  line, a line that is not understood, details without their attempt, a connection twice, an attempt it could not handle, a missing end or a
  reached limit makes the run incomplete. So does any increase in the system's counters `InErrors` (UDP),
  `Udp6InErrors`, `ListenOverflows` and `ListenDrops`; the card says how many packets that
  were. Other losses, such as in the network interface or connection tracking, are not seen.
- Attempts over other protocols than TCP and UDP, such as ICMP, are not seen.
- The recorder closes a connection after half a second of silence. If a client sends the
  TLS name or the HTTP host later, the card shows only the address.
- If write or network recording fails, the run is reported as incomplete
  rather than clean.
- One short session is observed. Delayed or conditional behaviour may not
  trigger. In a container the tools are listed once, at the start.
- Non-DNS UDP is counted without its destination. If the runtime has no IPv6
  NAT support, IPv6 attempts are blocked but not recorded.
- OCI packages and non-stdio package transports are not run in this
  milestone.

## Cleanup

Each run tries to remove its containers and its run image, also after Ctrl-C. If that
fails, the card names what can be left; after Ctrl-C there is no card. A step that was cut
off by a time limit can still finish in the runtime later.
It removes only what carries the label of this one run, by the id that the runtime reports.
If a container of the same name already exists, it is left alone and the run ends.
Volumes that an image declares are removed with their container. They carry no label.
The base images and the small sinkhole image stay cached. The sinkhole image is built again
in every run, mostly from the cache, and started by the id that the build returns. The first
build needs a network connection. Only the base images are used by their names. The
containers and images that the command creates carry the label `io.mcp-audit.trust=1`, so
leftovers from a killed process can be found with:

```sh
docker ps -a --filter label=io.mcp-audit.trust=1
docker images -a --filter label=io.mcp-audit.trust=1
```

## Live test lane

The default test suite uses synthetic fixtures only. With a runtime available,
`MCP_AUDIT_TRUST_DOCKER=1 uv run pytest tests/test_trust.py -k live` builds
the sinkhole image and checks that it records and blocks egress. It never
installs a third-party package.
