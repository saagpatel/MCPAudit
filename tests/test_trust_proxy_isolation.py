"""Proxy addresses of the runtime client's own config never reach a trust container.

The stand-in client merges `proxies` the way the Docker client does: a value from its
config.json is used unless the command line sets that variable. No container is started.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_audit.trust.models import PackageRef
from mcp_audit.trust.sandbox import (
    MAX_ERROR_BYTES,
    WITHHELD,
    Sandbox,
    SandboxConfig,
    SandboxError,
    error_tail,
)
from mcp_audit.trust.session import _describe

SECRET = "synthetic-proxy-password"
CLIENT = (
    f"#!{sys.executable}\n"
    + r"""
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
config = Path(os.environ["DOCKER_CONFIG"])
flag = {"run": "--env", "exec": "--env", "build": "--build-arg"}.get(args[0])
if flag:
    env = {}
    for option, value in zip(args, args[1:]):
        if option == flag:
            key, given, text = value.partition("=")
            env[key] = text if given else os.environ.get(key, "")
    for field, value in json.loads((config / "config.json").read_text())["proxies"]["default"].items():
        key = {"httpProxy": "HTTP_PROXY", "httpsProxy": "HTTPS_PROXY", "ftpProxy": "FTP_PROXY",
               "allProxy": "ALL_PROXY", "noProxy": "NO_PROXY"}[field]
        env.setdefault(key, value)
        env.setdefault(key.lower(), value)
    with (config / "calls.jsonl").open("a") as log:
        log.write(json.dumps({"verb": args[0], "env": env, "client": dict(os.environ)}) + "\n")
if args[0] == "build":
    sys.stdin.buffer.read()
elif args[0] == "version":
    print("1 linux/any")
elif args[0] == "run":
    print('MCPAUDIT_META={"version": "1.0.0", "bin": "cli.js"}')
elif args[0] == "logs":
    print('{"kind": "ready", "seq": 1, "ipv6": true}')
elif args[:2] == ["image", "inspect"] and "--format" not in args:
    sys.exit(1)
"""
)


async def test_client_proxies_reach_no_container(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = tmp_path / "docker"
    client.write_text(CLIENT)
    client.chmod(0o755)
    address = f"http://user:{SECRET}@proxy.example.test:3128"
    fields = ("httpProxy", "httpsProxy", "ftpProxy", "allProxy", "noProxy")
    (tmp_path / "config.json").write_text(
        json.dumps({"proxies": {"default": dict.fromkeys(fields, address)}})
    )
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path))
    monkeypatch.setenv("HTTPS_PROXY", address)
    monkeypatch.setenv("SOME_TOKEN", SECRET)

    async with Sandbox(SandboxConfig(binary=str(client), allow_install_scripts=True)) as sandbox:
        package = PackageRef(registry_type="npm", identifier="notes-mcp", version="1.0.0")
        prepared = await sandbox.prepare(package)
        await sandbox.start_sink()
        launch = sandbox.server_parameters(prepared, [], {"TOKEN": "placeholder"})
        subprocess.run([launch.command, *launch.args], env=launch.env, check=True, capture_output=True)
        await sandbox._stat(["/scratch"])

    calls = [json.loads(line) for line in (tmp_path / "calls.jsonl").read_text().splitlines()]
    assert [call["verb"] for call in calls] == ["run", "build", "run", "run", "exec"]
    for call in calls:
        assert SECRET not in json.dumps(call)
        proxies = {key: value for key, value in call["env"].items() if key.lower().endswith("_proxy")}
        assert len(proxies) == 10 and set(proxies.values()) == {""}


@pytest.mark.parametrize("failing", ["commit", "run"])
async def test_runtime_errors_hide_credentials_and_the_home_path(
    failing: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = tmp_path / "docker"
    client.write_text(
        f"#!{sys.executable}\nimport sys\n"
        "if sys.argv[1] == 'version': print('1 linux/any')\n"
        f"elif sys.argv[1] == '{failing}':\n"
        f"    sys.exit('proxy http://user:{SECRET}@proxy.example.test:3128 refused, "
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
    assert SECRET not in text and "proxy.example.test" in text
    assert "~/.docker/config.json" in text and f"{tmp_path}/" not in text and f"{tmp_path}-other/x" in text


def _log(text: str) -> io.TextIOWrapper:
    return io.TextIOWrapper(io.BytesIO(text.encode()), encoding="utf-8")


@pytest.mark.parametrize("cutoff", [4000, MAX_ERROR_BYTES])
def test_a_credential_across_the_cutoff_is_never_shown(cutoff: int) -> None:
    # The cutoff falls between the label and the value; then right behind the label's line.
    for gap in ("", "\n"):
        line = f"api_key={gap}{SECRET}"
        text = "start\n" + line + "\n" + "x\n" * ((cutoff - len(SECRET) - 1) // 2)
        for shown in (_describe(RuntimeError("x"), _log(text)), error_tail(text.encode(), 10**6)):
            assert SECRET not in shown and shown.endswith("x | x")
    # All on one line: what is kept starts exactly with the value.
    one_line = f"api_key={SECRET} " + "b" * (cutoff - len(SECRET) - 1)
    for shown in (_describe(RuntimeError("x"), _log(one_line)), error_tail(one_line.encode(), 3)):
        assert SECRET not in shown
        assert cutoff == 4000 or WITHHELD in shown


def test_a_short_error_is_shown_in_full() -> None:
    assert error_tail(b"one\n\ntwo\nthree\nfour\n", 3) == "two | three | four"
    assert error_tail(b"", 3) == ""


def test_error_text_of_the_server_session_is_cleaned_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    log = _log(f"proxy http://user:{SECRET}@proxy.example.test:3128\nsee {tmp_path}/.docker/config.json\n")
    text = _describe(RuntimeError("x"), log)
    assert SECRET not in text and "~/.docker/config.json" in text and str(tmp_path) not in text
