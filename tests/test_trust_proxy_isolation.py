"""Proxy addresses of the runtime client's own config never reach a trust container.

The stand-in client merges `proxies` the way the Docker client does: a value from its
config.json is used unless the command line sets that variable. No container is started.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_audit.trust.models import PackageRef
from mcp_audit.trust.sandbox import Sandbox, SandboxConfig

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
