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

from mcp_audit.trust.models import EnvVar, PackageRef
from mcp_audit.trust.resolve import Resolver, TargetError, validate_package
from mcp_audit.trust.run import TrustOptions, observe_container, synthetic_env
from mcp_audit.trust.sandbox import Sandbox, SandboxConfig
from tests.test_trust_resolve import NAME, REGISTRY, FakeFetch, registry_routes, server_json

SECRET = "synthetic-proxy-password"
CLIENT = (
    f"#!{sys.executable}\n"
    + r"""
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
config = Path(os.environ["DOCKER_CONFIG"])
flag = {"run": "--env", "create": "--env", "exec": "--env", "build": "--build-arg"}.get(args[0])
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
        leaked = any("synthetic-proxy-password" in value for value in os.environ.values())
        log.write(json.dumps({"verb": args[0], "env": env, "leaked": leaked}) + "\n")
if args[0] == "cp":
    sys.stdin.buffer.read()
elif args[0] == "build":
    sys.stdin.buffer.read()
    print("sha256:" + "b" * 64)
elif args[0] == "version":
    print("1 linux/any")
elif args[0] == "commit" or "--detach" in args:
    print("a" * 64)
elif args[0] == "inspect":
    print("none")
elif args[0] == "run":
    print('MCPAUDIT_META={"version": "1.0.0", "bin": "cli.js"}')
elif args[0] == "logs":
    print('{"kind": "ready", "seq": 1, "ipv6": true}')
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
        assert SECRET not in json.dumps(call) and not call["leaked"]
        proxies = {key: value for key, value in call["env"].items() if key.lower().endswith("_proxy")}
        assert len(proxies) == 10 and set(proxies.values()) == {""}


def test_required_proxy_variables_stay_empty() -> None:
    names = ("HTTPS_PROXY", "no_proxy", "TOKEN")
    package = PackageRef(
        registry_type="npm", identifier="x", env=[EnvVar(name=name, required=True) for name in names]
    )
    assert list(synthetic_env(package)) == ["TOKEN"]


async def test_a_failed_install_still_names_the_empty_proxy_variable(tmp_path: Path) -> None:
    client = tmp_path / "docker"
    client.write_text('#!/bin/sh\n[ "$1" = version ] && echo "1 linux/any" && exit 0\nexit 1\n')
    client.chmod(0o755)
    package = PackageRef(
        registry_type="npm", identifier="x", version="1.0.0", env=[EnvVar(name="HTTPS_PROXY", required=True)]
    )
    options = TrustOptions(sandbox=SandboxConfig(binary=str(client)))
    observation, _, _ = await observe_container(package, options)
    assert observation.error is not None and "Package install failed" in observation.error
    assert any("HTTPS_PROXY" in limit for limit in observation.limits)


@pytest.mark.parametrize("name", ["HTTPS_PROXY=http://proxy.example.test", "A\0B", "A\nB"])
def test_a_malformed_variable_name_stops_before_any_container(name: str) -> None:
    server = server_json()
    server["packages"][0]["environmentVariables"] = [{"name": name, "isRequired": True}]
    resolution = Resolver(FakeFetch(registry_routes(server)), REGISTRY).resolve(NAME)
    assert resolution.package is None and "malformed name" in str(resolution.checks)
    package = PackageRef(registry_type="npm", identifier="x", env=[EnvVar(name=name, required=True)])
    with pytest.raises(TargetError, match="malformed name"):
        validate_package(package)
