import subprocess
import sys

import pytest
from runtime.tools.exceptions import ToolTimeoutError
from runtime.tools.sandbox import DockerSandbox, LocalSandbox, SandboxSpec


def docker_spec():
    return SandboxSpec(
        command=["nmap", "-sV", "inscope.example.local"],
        env={"PATH": "/usr/bin", "API_KEY": "secret"},
        timeout_seconds=30,
        max_output_bytes=1024,
        memory_mb=256,
        cpus=0.5,
        container_image="instrumentisto/nmap:latest",
        container_network="bridge",
        container_name="metis-test",
    )


def test_docker_command_applies_isolation_and_resource_limits():
    command = DockerSandbox("docker").build_command(docker_spec())

    assert command[:3] == ["docker", "run", "--rm"]
    assert "--cap-drop=ALL" in command
    assert "--security-opt=no-new-privileges" in command
    assert "--read-only" in command
    assert "--pids-limit=256" in command
    assert "--memory=256m" in command
    assert "--cpus=0.5" in command
    assert "--network=bridge" in command
    assert "--name" in command and "metis-test" in command
    assert command[-4:] == [
        "instrumentisto/nmap:latest",
        "nmap",
        "-sV",
        "inscope.example.local",
    ]
    # No host filesystem may be mounted, and env values must not appear in argv.
    assert "-v" not in command and "--mount" not in command
    assert "secret" not in command
    assert command[command.index("-e") + 1] == "API_KEY"
    assert "PATH" not in [command[i + 1] for i, item in enumerate(command) if item == "-e"]


def test_docker_timeout_removes_the_container(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[1] == "run":
            raise subprocess.TimeoutExpired(command, 30)
        return subprocess.CompletedProcess(command, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(ToolTimeoutError):
        DockerSandbox("docker").run(docker_spec())

    run_command = calls[0]
    name = run_command[run_command.index("--name") + 1]
    assert calls[1] == ["docker", "rm", "-f", name]


def test_local_sandbox_enforces_output_limit():
    spec = SandboxSpec(
        command=[sys.executable, "-c", "print('x' * 200)"],
        env={"PATH": "/usr/bin:/bin"},
        timeout_seconds=10,
        max_output_bytes=10,
    )
    result = LocalSandbox().run(spec)

    assert result.exit_code == 0
    assert result.truncated is True
    assert len(result.stdout) == 10


def test_local_sandbox_enforces_timeout():
    spec = SandboxSpec(
        command=[sys.executable, "-c", "import time; time.sleep(5)"],
        env={"PATH": "/usr/bin:/bin"},
        timeout_seconds=1,
        max_output_bytes=1024,
    )
    with pytest.raises(ToolTimeoutError):
        LocalSandbox().run(spec)
