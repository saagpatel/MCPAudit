"""`mcp-audit trust TARGET`: check an MCP server before you install it."""

from __future__ import annotations

import json
import os
import secrets
import warnings
from contextlib import suppress
from pathlib import Path

import anyio
import click
from pydantic import ValidationError

from mcp_audit.artifact_paths import refuse_client_configs, validate_artifact_paths
from mcp_audit.redaction import one_line_path
from mcp_audit.trust.local import LocalError, read_project, resolve_folder, tree_digest
from mcp_audit.trust.models import TrustPin
from mcp_audit.trust.render import html, terminal
from mcp_audit.trust.resolve import (
    DEFAULT_REGISTRY_URL,
    Resolver,
    TargetError,
    checked_url,
    default_fetcher,
    parse_target,
    target_key,
)
from mcp_audit.trust.run import TrustOptions, run_trust
from mcp_audit.trust.sandbox import (
    DEFAULT_NODE_IMAGE,
    DEFAULT_PYTHON_IMAGE,
    DEFAULT_SINK_BASE_IMAGE,
    RuntimeUnavailable,
    SandboxConfig,
)
from mcp_audit.trust.session import ExercisePlan
from mcp_audit.trust.shown import without_logs

EXIT_CODES = {"no_mismatches_observed": 0, "review": 1, "do_not_install": 1, "incomplete": 3}


def _outputs(folders: list[Path], pin: Path | None) -> tuple[Path, Path, Path]:
    """The files this run writes, in the last folder. None may be the pin it reads, also not by a link.

    Nor may a folder that this command makes be a link: it could lead to files of someone else.
    """
    for folder in folders:
        if folder.is_symlink():
            text = f"The folder {one_line_path(folder)} is a link, so nothing is written there."
            raise click.BadParameter(text, param_hint="--out")
    card_file, page_file, pin_file = (folders[-1] / name for name in ("card.json", "card.html", "pin.json"))
    if pin is not None:
        if pin_file.exists() and pin_file.samefile(pin):
            # Never move the baseline: a drifted surface must not become the next anchor.
            pin_file = folders[-1] / "pin.new.json"
        outputs = [("--out", path) for path in (card_file, page_file, pin_file)]
        validate_artifact_paths(outputs, [pin])
    else:
        refuse_client_configs([("--out", path) for path in (card_file, page_file, pin_file)])
    return card_file, page_file, pin_file


# Whether files can be reached relative to an open folder; not on Windows.
RELATIVE = {os.open, os.mkdir, os.rename, os.unlink} <= os.supports_dir_fd


def _place(folder: Path | int) -> tuple[int, int] | None:
    """Which folder this is, whatever its name: device and file number, or None if there is none."""
    try:
        found = os.stat(folder)
    except OSError:
        return None
    return found.st_dev, found.st_ino


def _open(folders: list[Path]) -> int | None:
    """Make and open the output folder. All files go to this very folder, whatever its name stands for later.

    Without files relative to an open folder (Windows) it is None, and each file goes by its full name.
    """
    if not RELATIVE:
        folders[-1].mkdir(parents=True, exist_ok=True)
        return None
    folders[0].mkdir(parents=True, exist_ok=True)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    opened = os.open(folders[0], flags)
    for folder in folders[1:]:
        try:
            with suppress(FileExistsError):
                os.mkdir(folder.name, dir_fd=opened)
            inner = os.open(folder.name, flags, dir_fd=opened)
        finally:
            os.close(opened)
        opened = inner
    return opened


def _put(folder: int | None, path: Path, text: str) -> None:
    """Replace a file, or the link in its place, by a new file that only its owner can read."""
    target = path if folder is None else Path(path.name)
    temporary = target.with_name(f".{path.name}.{secrets.token_hex(16)}")
    opened = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=folder)
    try:
        with open(opened, "w", encoding="utf-8") as file:
            file.write(text)
        os.replace(temporary, target, src_dir_fd=folder, dst_dir_fd=folder)
    except BaseException:
        with suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=folder)
        raise


@click.command("trust")
@click.argument("target")
@click.option(
    "--out",
    "out_dir",
    type=click.Path(file_okay=False, path_type=Path),
    help="Directory for card.json, card.html and pin.json [default: ./mcp-audit-trust/<server>].",
)
@click.option("--json", "as_json", is_flag=True, help="Print the card as JSON instead of text.")
@click.option(
    "--pin",
    "pin_path",
    type=click.Path(dir_okay=False, exists=True, path_type=Path),
    help="Earlier pin.json to compare the tool surface against (drift).",
)
@click.option(
    "--safe-tool",
    "safe_tools",
    multiple=True,
    help="Allow calls to this tool without a read-only hint; safety checks and the call budget "
    "still apply. Repeatable.",
)
@click.option("--max-calls", default=10, show_default=True, type=click.IntRange(0, 50))
@click.option("--call-timeout", default=20.0, show_default=True, type=click.FloatRange(1, 300))
@click.option(
    "--allow-install-scripts",
    is_flag=True,
    help="Run npm install scripts and allow PyPI source builds during install.",
)
@click.option("--runtime", default="docker", show_default=True, help="Docker-compatible container CLI.")
@click.option("--registry-url", default=DEFAULT_REGISTRY_URL, show_default=True)
@click.option("--node-image", default=DEFAULT_NODE_IMAGE, show_default=True)
@click.option("--python-image", default=DEFAULT_PYTHON_IMAGE, show_default=True)
@click.option("--sink-image", default=DEFAULT_SINK_BASE_IMAGE, show_default=True)
def trust(
    target: str,
    out_dir: Path | None,
    as_json: bool,
    pin_path: Path | None,
    safe_tools: tuple[str, ...],
    max_calls: int,
    call_timeout: float,
    allow_install_scripts: bool,
    runtime: str,
    registry_url: str,
    node_image: str,
    python_image: str,
    sink_image: str,
) -> None:
    """Check an MCP server before installing it (experimental).

    Experimental: output, rules and flags may change. Known limits: file reads
    are not recorded; only tools declared read-only (plus any --safe-tool) can be
    called, with synthetic inputs; one short session is observed; remote servers
    are only listed from outside, so their own writes and egress are unseen. A clean card is
    evidence, not a guarantee. See docs/guides/trust-before-connect.md.

    TARGET is an MCP Registry name (io.github.owner/name), npm:PACKAGE[@VERSION],
    pypi:PACKAGE[==VERSION], local:PATH (a Python project folder, copied and
    never mounted), or an https:// remote URL. Packages, or the dependencies of
    a local folder, are installed in one throwaway container with normal network
    access, then run in a second one with no real network. Neither has host
    mounts or credentials.
    Proxy settings are not passed on, so an install behind a proxy can fail. With
    --allow-install-scripts, package code runs during the networked install.
    Remote servers are only listed from outside. Writes a verdict card
    (terminal, JSON, HTML) and a pin of tool names and descriptions for later
    drift checks.

    Exit codes: 0 no mismatches observed, 1 review or do not install,
    2 an argument, the pin or the output folder is refused, 3 incomplete, or no container
    runtime for a package (remote URLs need none), 130 stopped with Ctrl-C.
    """
    try:
        checked = parse_target(target)
    except TargetError as exc:
        raise click.BadParameter(str(exc), param_hint="TARGET") from None
    try:
        if not checked_url(registry_url).startswith("https://"):
            raise TargetError("The registry address must use https://.")
    except TargetError as exc:
        raise click.BadParameter(str(exc), param_hint="--registry-url") from None
    previous = None
    if pin_path is not None:
        try:
            previous = TrustPin.model_validate_json(pin_path.read_text(encoding="utf-8"))
        except (OSError, ValidationError, ValueError) as exc:
            raise click.BadParameter(
                f"Not a sound trust pin of the current format ({type(exc).__name__}). "
                "Run once without --pin to make a new one.",
                param_hint="--pin",
            ) from None
    # The folder depends on the target alone, so the next run finds it again.
    base = Path("mcp-audit-trust")
    folders = [out_dir] if out_dir else [base, base / target_key(checked)]
    _outputs(folders, pin_path)
    before = _place(folders[-1])
    options = TrustOptions(
        sandbox=SandboxConfig(
            binary=runtime,
            node_image=node_image,
            python_image=python_image,
            sink_base_image=sink_image,
            allow_install_scripts=allow_install_scripts,
        ),
        plan=ExercisePlan(max_calls=max_calls, call_timeout=call_timeout, safe_tools=frozenset(safe_tools)),
        previous_pin=previous,
    )
    resolver = Resolver(default_fetcher(registry_url), registry_url)
    project: Path | None = None
    digest = ""
    if checked.kind == "local":
        try:
            project = resolve_folder(checked.name)
            read_project(project)
            target_folder = folders[-1].resolve()
            if target_folder == project or project in target_folder.parents:
                raise LocalError(
                    "The output folder is inside the project folder, which would change it. "
                    "Use --out with a folder elsewhere."
                )
            digest = tree_digest(project)
        except (LocalError, OSError) as exc:
            reason = str(exc) if isinstance(exc, LocalError) else type(exc).__name__
            click.echo(f"Error: The folder cannot be checked. {reason}", err=True)
            raise SystemExit(3) from None
    try:
        # Also while the event loop closes; warnings of libraries can hold what the server sent.
        with without_logs(), warnings.catch_warnings(action="ignore"):
            result = anyio.run(run_trust, target, resolver, options)
    except LocalError as exc:
        click.echo(f"Error: {exc}", err=True)
        click.echo("Nothing was copied or started.", err=True)
        raise SystemExit(3) from None
    except RuntimeUnavailable as exc:
        click.echo(f"Error: {exc}", err=True)
        click.echo("Nothing was installed or started. Start a container runtime and rerun.", err=True)
        raise SystemExit(3) from None
    except KeyboardInterrupt:
        click.echo("Stopped; no card was made.", err=True)
        raise SystemExit(130) from None
    except Exception as exc:  # noqa: BLE001 - a traceback would repeat text from outside
        click.echo(
            f"Error: The check stopped unexpectedly ({type(exc).__name__}); no card was made.", err=True
        )
        raise SystemExit(3) from None
    if project is not None:
        try:
            changed = tree_digest(project) != digest
        except (LocalError, OSError):
            changed = True
        if changed:
            click.echo("Error: The folder changed during the check, so no card was written.", err=True)
            raise SystemExit(3)
    card = result.card
    payload = card.model_dump_json(by_alias=True, indent=2)
    written: list[Path] = []
    failure, refused, moved = None, False, False
    texts = [payload + "\n", html(card)]
    if result.pin is not None:
        texts.append(result.pin.model_dump_json(by_alias=True, indent=2) + "\n")
    try:
        _outputs(folders, pin_path)  # Again, because a link can have changed during the run.
        opened = _open(folders)
        try:
            here = _place(folders[-1] if opened is None else opened)
            before = before or here
            for path, text in zip(_outputs(folders, pin_path), texts, strict=False):
                # An open folder stays the same; without one, each file needs a look.
                if here != before or ((opened is None or not written) and _place(folders[-1]) != here):
                    raise click.BadParameter("The output folder was replaced. The new one gets no file.")
                _put(opened, path, text)
                written.append(path)
        finally:
            if opened is not None:
                moved = _place(opened) != _place(folders[-1])
                os.close(opened)
    except click.BadParameter as exc:
        failure, refused = f"Error: {exc.message}", True
    except OSError as exc:
        failure = (
            f"Error: Not every file could be written ({type(exc).__name__}). Choose a folder with --out."
        )
    moved_note = "The output folder was moved during the run, and the files are in it."
    if as_json:
        click.echo(json.dumps(json.loads(payload), indent=2))
        if moved and written:
            click.echo(moved_note, err=True)
    else:
        paths = "not every file" if refused else ", ".join(map(one_line_path, written)) or "nothing"
        if moved and written:
            paths = moved_note
        # An output that is not UTF-8 gets "?" for what it cannot print, never an error.
        encoding = click.get_text_stream("stdout").encoding or "utf-8"
        text = f"{terminal(card)}\n\nWritten: {paths}"
        click.echo(text.encode(encoding, "replace").decode(encoding))
    if result.pin is None and not moved and (folders[-1] / "pin.json").exists():
        click.echo("This run made no pin. The pin.json in the folder is from an earlier run.", err=as_json)
    if failure:
        click.echo(failure, err=True)
    if refused:
        raise SystemExit(2)
    raise SystemExit(EXIT_CODES[card.verdict] or (3 if failure else 0))
