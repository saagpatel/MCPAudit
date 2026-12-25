"""Check CLI artifact destinations before any report file is written."""

import errno
import unicodedata
from collections.abc import Iterable
from pathlib import Path

import click

from mcp_audit.redaction import one_line_path

_Identity = tuple[int, int, tuple[str, ...]]


def _identity(path: Path) -> _Identity:
    """The file behind any name for it, or the place where a missing file would be created.

    Names that are not there yet count as equal when only their case differs, because
    the file system may ignore case.
    """
    resolved = path.resolve()
    for place in (resolved, *resolved.parents):
        try:
            info = place.stat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        missing = resolved.relative_to(place).parts
        return info.st_dev, info.st_ino, tuple(unicodedata.normalize("NFC", p).casefold() for p in missing)
    raise FileNotFoundError(errno.ENOENT, "no existing parent folder")


def _is_link_loop(exc: Exception) -> bool:
    # Path.resolve() raises RuntimeError for a loop up to Python 3.12.
    return isinstance(exc, RuntimeError) or getattr(exc, "errno", None) == errno.ELOOP


def validate_artifact_paths(outputs: Iterable[tuple[str, Path | None]], inputs: Iterable[Path]) -> None:
    """Reject input/output and output/output aliases, including hard links."""
    destinations = [(flag, path) for flag, path in outputs if path is not None]
    if not destinations:
        return
    protected: list[tuple[_Identity, str]] = []
    for path in inputs:
        try:
            protected.append((_identity(path), "an input file"))
        except (OSError, RuntimeError, ValueError) as exc:
            if _is_link_loop(exc):
                continue  # it leads to no file, so no report can replace one
            problem = f"{type(exc).__name__} at {one_line_path(path)}"
            raise click.BadParameter(
                f"Cannot verify input paths: {problem}; no report written", param_hint=destinations[0][0]
            ) from None
    for flag, path in destinations:
        try:
            identity = _identity(path)
        except (OSError, RuntimeError, ValueError) as exc:
            raise click.BadParameter(
                f"Cannot verify output path: {type(exc).__name__}; no report written", param_hint=flag
            ) from None
        for other, label in protected:
            if identity == other:
                raise click.BadParameter(
                    f"Output {one_line_path(path)} aliases {label}; no artifacts written.", param_hint=flag
                )
        protected.append((identity, f"artifact destination {flag}"))
