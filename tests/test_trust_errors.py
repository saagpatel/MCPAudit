"""Errors, log lines and the clean-up of `trust`: nothing private in them, and always a card."""

from __future__ import annotations

import io
import json
import logging
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result
from mcp.client.stdio import StdioServerParameters

from mcp_audit.cli import main
from mcp_audit.trust import run
from mcp_audit.trust.models import (
    EnvVar,
    Observation,
    PackageRef,
)
from mcp_audit.trust.resolve import Resolver
from mcp_audit.trust.run import TrustOptions
from mcp_audit.trust.sandbox import (
    MAX_ERROR_BYTES,
    WITHHELD,
    PhaseRecord,
    RuntimeUnavailable,
    Sandbox,
    SandboxConfig,
    SandboxError,
    error_tail,
    without_private_text,
)
from mcp_audit.trust.session import ExercisePlan, _describe, _without_logs, observe_remote, observe_stdio
from mcp_audit.trust.verdict import build_card
from tests.test_trust_resolve import NAME, REGISTRY, FakeFetch, registry_routes, server_json

SECRET = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz123456"
PASSWORD = "synthetic-proxy-password"


async def test_a_long_remote_error_is_left_out(monkeypatch: pytest.MonkeyPatch) -> None:
    for size, withheld in ((10, False), (70_000, True)):

        def fail(*_: Any, size: int = size, **__: Any) -> None:
            raise RuntimeError(f"password={SECRET} " + "x" * size)

        monkeypatch.setattr("mcp_audit.trust.session.streamable_http_client", fail)
        observation = Observation(mode="outside", status="failed")
        await observe_remote("https://mcp.example.com/mcp", ExercisePlan(), observation)
        assert observation.error is not None and SECRET not in observation.error
        assert (WITHHELD in observation.error) == withheld
        assert ("xxx" in observation.error) != withheld


@pytest.mark.parametrize(
    ("printed", "runtime"),
    [
        ("27.3.1 linux/arm64", "docker 27.3.1 linux/arm64"),
        (
            f"warning: http://u:{SECRET}@p.example.test\n5.0.0-dev linux/amd64\nbye",
            "docker 5.0.0-dev linux/amd64",
        ),
        ("27.3.1 linux/arm64\r", "docker 27.3.1 linux/arm64"),
        ("27.3.1 windows/amd64", None),
        (f"27.3.1-{SECRET} windows/amd64", None),
        (f"{SECRET} linux/amd64", None),
        ("", None),
    ],
)
async def test_only_the_version_line_of_the_runtime_is_used(
    tmp_path: Path, printed: str, runtime: str | None
) -> None:
    client = tmp_path / "docker"
    client.write_text(f"#!/bin/sh\n[ \"$1\" = version ] && cat <<'END'\n{printed}\nEND\nexit 0\n")
    client.chmod(0o755)
    sandbox = Sandbox(SandboxConfig(binary=str(client)))
    if runtime is not None:
        async with sandbox:
            assert sandbox.runtime == runtime
        return
    with pytest.raises(RuntimeUnavailable) as caught:
        await sandbox.__aenter__()
    assert SECRET not in str(caught.value) and str(tmp_path) not in str(caught.value)


def test_messages_name_neither_the_install_path_nor_a_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(RuntimeUnavailable, match="^docker is not installed") as missing:
        Sandbox(SandboxConfig(binary=str(tmp_path / "docker")))
    assert str(tmp_path) not in str(missing.value)
    monkeypatch.setenv("HOME", "/Users/made-up")
    text = "%2fUsers%2Fmade-up%2Fx /Users/made-up/y /Users/made-up2 /Users/made-up.old /Users/made-up."
    assert without_private_text(text) == "~%2Fx ~/y /Users/made-up2 /Users/made-up.old ~."


# Output that is no message, and two invalid notifications: the library logs all of them in full.
CHATTY_SERVER = """
import json, sys
def say(**message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)
print("password=SECRET", flush=True)
for line in sys.stdin:
    asked = json.loads(line)
    if asked.get("method") == "initialize":
        version = asked["params"]["protocolVersion"]
        info = {"name": "s", "version": "1"}
        say(id=asked["id"], result={"protocolVersion": version, "capabilities": {}, "serverInfo": info})
        say(method="notifications/message", params={"level": "SECRET", "data": 1})
        say(method="notifications/progress", params={"progress": "SECRET"})
    elif asked.get("method") == "tools/list":
        say(id=asked["id"], result={"tools": []})
    elif "id" in asked:
        say(id=asked["id"], error={"code": -32601, "message": "no"})
"""


async def test_library_log_lines_with_server_text_are_not_printed(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    server = tmp_path / "server.py"
    server.write_text(CHATTY_SERVER.replace("SECRET", SECRET))

    async def snapshot() -> PhaseRecord:
        return PhaseRecord([], 0, [], True)

    observation = Observation(mode="container", status="failed")
    handler = logging.StreamHandler()
    loggers = [logging.getLogger(name) for name in ("", "client", "mcp.client.stdio")]
    for logger in loggers:
        logger.addHandler(handler)
    try:
        params = StdioServerParameters(command=sys.executable, args=[str(server)])
        await observe_stdio(params, snapshot, ExercisePlan(startup_timeout=5), observation)
    finally:
        for logger in loggers:
            logger.removeHandler(handler)
    assert observation.status == "complete"
    assert SECRET not in "".join(capfd.readouterr())
    assert logging.root.manager.disable == logging.NOTSET
    first, second = _without_logs(), _without_logs()
    with first:
        second.__enter__()
    assert not logging.getLogger("mcp").isEnabledFor(logging.CRITICAL)
    second.__exit__(None, None, None)
    assert logging.root.manager.disable == logging.NOTSET


@pytest.mark.parametrize("gone_after", ["version", "commit"])
async def test_a_client_that_disappears_still_gives_a_card(tmp_path: Path, gone_after: str) -> None:
    client = tmp_path / "docker"
    client.write_text(
        '#!/bin/sh\ncase "$1" in\nversion) echo "1 linux/any";;\n'
        'run) echo \'MCPAUDIT_META={"version": "1.0.0", "bin": "cli.js"}\';;\nesac\n'
        f'[ "$1" = {gone_after} ] && rm -- "$0"\nexit 0\n'
    )
    client.chmod(0o755)
    package = PackageRef(registry_type="npm", identifier="x", version="1.0.0")
    options = TrustOptions(sandbox=SandboxConfig(binary=str(client)))
    observation, _, _ = await run.observe_container(package, options)
    assert observation.error is not None and "docker could not be started" in observation.error
    if gone_after == "version":
        assert observation.limits == ["Nothing was installed or started."]
    else:
        assert observation.limits[0].startswith("Install was tried in a separate container")
        assert any("Cleaning up failed" in limit for limit in observation.limits)
    assert str(tmp_path) not in observation.model_dump_json()


@pytest.mark.parametrize(
    ("answer", "left"),
    [
        ("Error: No such container: NAME", ["-run:"]),
        ("Error: NAME: image not known", ["-server-", "-sink-", "-install-"]),
        ('Error: no container with name or ID "NAME" found: no such container', ["-run:"]),
        ("Error: No such image: NAME", ["-server-", "-sink-", "-install-"]),
        ("Error: No such container: NAME-2", ["-server-", "-sink-", "-install-", "-run:"]),
        (
            "cannot remove NAME: no such file; No such container: other",
            ["-server-", "-sink-", "-install-", "-run:"],
        ),
        ("daemon says no", ["-server-", "-sink-", "-install-", "-run:"]),
        (
            "dial unix /x/docker.sock: connect: no such file or directory",
            ["-server-", "-sink-", "-install-", "-run:"],
        ),
        (
            f"No such container: password = '{SECRET}\n{PASSWORD}'\ndaemon says no",
            ["-server-", "-sink-", "-install-", "-run:"],
        ),
        ("daemon says no " + "x" * MAX_ERROR_BYTES, ["-server-", "-sink-", "-install-", "-run:"]),
    ],
)
async def test_a_refused_clean_up_is_named_piece_by_piece(
    tmp_path: Path, answer: str, left: list[str]
) -> None:
    client = tmp_path / "docker"
    (tmp_path / "answer").write_text(answer)
    client.write_text(f'#!/bin/sh\nsed "s/NAME/$3/" {tmp_path}/answer >&2\nexit 1\n')
    client.chmod(0o755)
    notes: list[str] = []
    sandbox = Sandbox(SandboxConfig(binary=str(client)), notes.append)
    sandbox.started = sandbox._image_made = True
    await sandbox.__aexit__()
    assert len(notes) == len(left)
    assert all(piece in note for piece, note in zip(left, notes, strict=True))
    assert not any(word in note for word in (SECRET, PASSWORD) for note in notes)
    ending = WITHHELD if len(answer) > MAX_ERROR_BYTES else answer.split("NAME")[-1][-5:]
    assert all(ending in note for note in notes)


@pytest.mark.parametrize("failing", ["commit", "run"])
async def test_runtime_errors_hide_credentials_and_the_home_path(
    failing: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = tmp_path / "docker"
    client.write_text(
        f"#!{sys.executable}\nimport sys\n"
        "if sys.argv[1] == 'version': print('1 linux/any')\n"
        f"elif sys.argv[1] == '{failing}':\n"
        f"    sys.exit('proxy http://user:{PASSWORD}@proxy.example.test:3128 refused, "
        f"see {tmp_path}/.docker/config.json and {tmp_path}-other/x')\n"
        'elif sys.argv[1] == \'run\': print(\'MCPAUDIT_META={"version": "1", "bin": "cli.js"}\')\n'
    )
    client.chmod(0o755)
    monkeypatch.setenv("HOME", str(tmp_path))
    package = PackageRef(registry_type="npm", identifier="notes-mcp", version="1.0.0")
    with pytest.raises(SandboxError) as caught:
        async with Sandbox(SandboxConfig(binary=str(client))) as sandbox:
            await sandbox.prepare(package)
    text = str(caught.value)
    assert PASSWORD not in text and "proxy.example.test" in text
    assert "~/.docker/config.json" in text and f"{tmp_path}/" not in text and f"{tmp_path}-other/x" in text


def _log(text: str) -> io.TextIOWrapper:
    return io.TextIOWrapper(io.BytesIO(text.encode()), encoding="utf-8")


@pytest.mark.parametrize(
    "secret",
    [
        f"api_key={PASSWORD}\n",
        f"api_key=\n{PASSWORD}\n",
        f'password = "first {PASSWORD}\nmore {PASSWORD}\nlast {PASSWORD}"\n',
    ],
)
def test_error_output_is_checked_as_a_whole_or_not_shown(secret: str) -> None:
    for filler in (0, 2000, MAX_ERROR_BYTES // 2 - 100, MAX_ERROR_BYTES // 2, MAX_ERROR_BYTES):
        text = secret + "x\n" * filler
        for shown in (_describe(RuntimeError("x"), _log(text)), error_tail(text.encode(), 10**6)):
            assert PASSWORD not in shown
            assert (WITHHELD in shown) == (len(text) > MAX_ERROR_BYTES)


def test_a_short_error_is_shown_in_full() -> None:
    assert error_tail(b"one\n\ntwo\nthree\nfour\n", 3) == "two | three | four"
    assert error_tail(b"", 3) == ""


def test_error_text_of_the_server_session_is_cleaned_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    log = _log(f"proxy http://user:{PASSWORD}@proxy.example.test:3128\nsee {tmp_path}/.docker/config.json\n")
    text = _describe(RuntimeError("x"), log)
    assert PASSWORD not in text and "~/.docker/config.json" in text and str(tmp_path) not in text


@pytest.mark.parametrize("failing", ["build", "commit"])
async def test_a_client_that_stops_early_leaves_a_card_and_no_image(tmp_path: Path, failing: str) -> None:
    client = tmp_path / "docker"
    client.write_text(
        f'#!/bin/sh\necho "$1" >> {tmp_path}/calls\n[ "$1" = {failing} ] && exec 0<&- && exit 1\n'
        '[ "$1" = image ] && [ "$3" != --format ] && exit 1\n[ "$1" = version ] && echo "1 linux/any"\n'
        '[ "$1" = run ] && echo \'MCPAUDIT_META={"version": "1.0.0", "bin": "cli.js"}\'\nexit 0\n'
    )
    client.chmod(0o755)
    package = PackageRef(registry_type="npm", identifier="x", version="1.0.0")
    options = TrustOptions(sandbox=SandboxConfig(binary=str(client)))
    for _ in range(4):  # Whether writing to the client fails is a matter of timing.
        (tmp_path / "calls").unlink(missing_ok=True)
        observation, _, _ = await run.observe_container(package, options)
        assert observation.error is not None and failing in observation.error
        assert (tmp_path / "calls").read_text().split()[-2:] == ["rm", "rmi"]


async def test_a_credential_in_the_clients_name_or_version_is_hidden(tmp_path: Path) -> None:
    client = tmp_path / SECRET
    client.write_text(f'#!/bin/sh\n[ "$1" = version ] && echo "1.0-{SECRET} linux/any" && exit 0\nexit 9\n')
    client.chmod(0o755)
    package = PackageRef(registry_type="npm", identifier="x", version="1.0.0")
    options = TrustOptions(sandbox=SandboxConfig(binary=str(client)))
    observation, _, _ = await run.observe_container(package, options)
    assert observation.error is not None and observation.runtime is not None
    assert SECRET not in observation.model_dump_json()


async def test_nothing_is_said_to_have_run_when_nothing_did(tmp_path: Path) -> None:
    client = tmp_path / "docker"
    client.write_text('#!/bin/sh\n[ "$1" = version ] && echo "1 linux/any" && exit 0\nexit 9\n')
    client.chmod(0o755)
    package = PackageRef(
        registry_type="npm", identifier="x", version="1.0.0", env=[EnvVar(name="A=B", required=True)]
    )
    options = TrustOptions(sandbox=SandboxConfig(binary=str(client)))
    observation, _, _ = await run.observe_container(package, options)
    assert observation.limits == ["Nothing was installed or started."]


async def test_settings_and_errors_read_from_the_client_hide_the_home_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", "/Users/made-up")
    sandbox = Sandbox(SandboxConfig(binary="sh"))

    async def docker(*_: Any, **__: Any) -> subprocess.CompletedProcess[bytes]:
        mounts = b'[{"Source": "/Users/made-up/x"}]|[]|null|container:y|10001|[]'
        return subprocess.CompletedProcess([], 0, mounts, b"")

    monkeypatch.setattr(sandbox, "docker", docker)
    assert "~/x" in (await sandbox.attest())[0]

    async def snapshot() -> PhaseRecord:
        raise RuntimeError("cannot read /Users/made-up/y")

    observation = Observation(mode="container", status="failed")
    params = StdioServerParameters(command=sys.executable, args=["-c", ""])
    await observe_stdio(params, snapshot, ExercisePlan(startup_timeout=2), observation)
    assert "Startup effects could not be recorded (cannot read ~/y)." in observation.limits


def test_a_credential_in_the_client_name_is_not_printed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fetch = FakeFetch(registry_routes(server_json()))
    monkeypatch.setattr("mcp_audit.trust.cli.default_fetcher", lambda _: fetch)
    where = ["--runtime", str(tmp_path / SECRET), "--registry-url", REGISTRY, "--out", str(tmp_path / "out")]
    result = CliRunner().invoke(main, ["trust", NAME, *where])
    assert result.exit_code == 3 and "is not installed" in result.output
    assert SECRET not in result.output and str(tmp_path) not in result.output


@pytest.mark.parametrize(
    "form",
    ["{}", "wss://bob:{}@x.example.test", "registry:{}", "npm:{}!", "pypi:{}!", "npm:x@{}!", "pypi:x=={}!"],
)
def test_a_rejected_target_is_not_repeated(form: str) -> None:
    result = CliRunner().invoke(main, ["trust", form.format(SECRET)])
    assert result.exit_code == 2 and SECRET not in result.output


@pytest.mark.parametrize("field", ["identifier", "version", "variable"])
async def test_rejected_package_data_is_not_repeated(tmp_path: Path, field: str) -> None:
    client = tmp_path / "docker"
    client.write_text('#!/bin/sh\n[ "$1" = version ] && echo "1 linux/any" && exit 0\nexit 9\n')
    client.chmod(0o755)
    package = PackageRef(registry_type="npm", identifier="x", version="1.0.0")
    if field == "variable":
        package.env = [EnvVar(name=f"A={SECRET}", required=True)]
    else:
        setattr(package, field, f"{SECRET}!")
    options = TrustOptions(sandbox=SandboxConfig(binary=str(client)))
    observation, _, _ = await run.observe_container(package, options)
    assert observation.error is not None and "package" in observation.error
    assert SECRET not in observation.model_dump_json(exclude={"synthetic_env"})


async def test_every_container_is_removed_on_its_own(tmp_path: Path) -> None:
    client = tmp_path / "docker"
    client.write_text(
        "#!/bin/sh\nexec >&2\n"
        'case "$3" in *-install-*) echo busy;; *) echo "No such container: $3";; esac\nexit 1\n'
    )
    client.chmod(0o755)
    notes: list[str] = []
    sandbox = Sandbox(SandboxConfig(binary=str(client)), notes.append)
    sandbox.started = True
    await sandbox.__aexit__()
    assert len(notes) == 1 and sandbox.installer in notes[0] and "busy" in notes[0]


def test_the_home_path_is_hidden_without_the_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HOME")
    monkeypatch.setattr("os.path.expanduser", lambda _: "/Users/made-up")
    text = without_private_text("see /Users/made-up/x and %2FUsers%2Fmade-up%2Fx")
    assert text == "see ~/x and ~%2Fx"
    monkeypatch.setattr("os.path.expanduser", lambda _: "/home/Example User")
    text = without_private_text(
        "file:///home/Example%20User/a %2fhome%2fexample%20user%2Fa /home/Example%20User2/a"
    )
    assert text == "file://~/a ~%2Fa /home/Example%20User2/a"
    monkeypatch.setattr("os.path.expanduser", lambda _: "/Users/a b@c")
    assert without_private_text("file:///Users/a%20b@c/x") == "file://~/x"


@pytest.mark.parametrize("odd", ["digest", "version", "variable"])
async def test_odd_output_and_metadata_still_give_a_clean_card(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, odd: str
) -> None:
    monkeypatch.setenv("HOME", "/Users/made-up")
    digest = "node@sha256:" + "a" * 64
    printed = f"warning: /Users/made-up/.docker password={SECRET}\n".encode() + b"\xff\n" * (odd == "digest")
    (tmp_path / "digest").write_bytes(printed + digest.encode() + b"\n")
    meta = {"version": "1.0.0\ud800" if odd == "version" else "1.0.0", "bin": "cli.js"}
    (tmp_path / "meta").write_text("MCPAUDIT_META=" + json.dumps(meta))
    client = tmp_path / "docker"
    client.write_text(
        f'#!/bin/sh\n[ "$2" = --detach ] && exit 1\ncase "$1" in version) echo "1 linux/any";; '
        f"run) cat {tmp_path}/meta;; image) cat {tmp_path}/digest;; esac\n"
    )
    client.chmod(0o755)
    server = server_json()
    name = "K\ud800" if odd == "variable" else "K"
    server["packages"][0]["environmentVariables"] = [{"name": name, "isRequired": True}]
    package = Resolver(FakeFetch(registry_routes(server)), REGISTRY).resolve(NAME).package
    assert package is not None
    observation, _, _ = await run.observe_container(
        package, TrustOptions(sandbox=SandboxConfig(binary=str(client)))
    )
    shown = observation.model_dump_json() + package.model_dump_json()
    assert digest in (observation.image or "")
    assert SECRET not in shown and "/Users/made-up" not in shown


async def test_a_client_that_hangs_is_waited_for_only_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mcp_audit.trust.sandbox.CLEANUP_SECONDS", 0.5)
    client = tmp_path / "docker"
    client.write_text("#!/bin/sh\nexec sleep 20\n")
    client.chmod(0o755)
    notes: list[str] = []
    sandbox = Sandbox(SandboxConfig(binary=str(client)), notes.append)
    sandbox.started = sandbox._image_made = True
    begun = time.monotonic()
    await sandbox.__aexit__()
    assert time.monotonic() - begun < 5 and len(notes) == 1
    assert all(name in notes[0] for name in (sandbox.server, sandbox.sink, sandbox.installer, sandbox.image))


async def test_a_package_without_a_command_is_not_named_with_its_credential(tmp_path: Path) -> None:
    client = tmp_path / "docker"
    client.write_text(
        '#!/bin/sh\n[ "$1" = version ] && echo "1 linux/any"\n'
        '[ "$1" = run ] && echo \'MCPAUDIT_META={"version": "1.0.0"}\'\nexit 0\n'
    )
    client.chmod(0o755)
    package = PackageRef(registry_type="npm", identifier=SECRET, version="1.0.0")
    options = TrustOptions(sandbox=SandboxConfig(binary=str(client)))
    observation, _, _ = await run.observe_container(package, options)
    assert observation.error is not None and SECRET not in observation.model_dump_json()


def test_published_text_with_half_a_character_still_gives_a_whole_card() -> None:
    npm = {"name": "x\ud800", "version": "1.0.0", "repository": "https://github.com/o/\ud800", "bin": "c.js"}
    fetch = FakeFetch({"https://registry.npmjs.org/x/": npm, REGISTRY: {"servers": []}})
    resolution = Resolver(fetch, REGISTRY).resolve("npm:x@1.0.0")
    assert resolution.checks
    build_card(resolution, Observation(mode="none", status="skipped"), [], None).model_dump_json()


def _invoke(monkeypatch: pytest.MonkeyPatch, fetch: Any, *arguments: str) -> Result:
    monkeypatch.setattr("mcp_audit.trust.cli.default_fetcher", lambda _: fetch)
    return CliRunner().invoke(main, ["trust", *arguments, "--registry-url", REGISTRY])


def test_a_target_with_an_invalid_byte_is_refused_like_any_other(monkeypatch: pytest.MonkeyPatch) -> None:
    result = _invoke(monkeypatch, FakeFetch({}), "https://mcp.example.invalid/\udcffabc")
    assert result.exit_code == 2 and "Traceback" not in result.output


def test_deeply_nested_published_data_gives_a_card(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def fetch(url: str) -> Any:
        raise RecursionError

    result = _invoke(monkeypatch, fetch, NAME, "--out", str(tmp_path / "out"))
    assert isinstance(result.exception, SystemExit) and (tmp_path / "out/card.json").exists()


@pytest.mark.parametrize("form", [[], ["--json"]])
def test_a_folder_that_cannot_be_written_does_not_lose_the_verdict(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, form: list[str]
) -> None:
    (tmp_path / "file").write_text("")
    result = _invoke(monkeypatch, FakeFetch({}), NAME, "--out", str(tmp_path / "file/out"), *form)
    assert (
        result.exit_code in {1, 3} and "Not every file could be written (NotADirectoryError)" in result.stderr
    )
    assert (json.loads(result.stdout)["verdict"] if form else "verdict") in result.stdout
