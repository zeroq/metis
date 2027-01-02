"""Execution sandboxes for controlled tool runs.

Local execution is retained for low-risk tools. High-risk tools or engagements
with ``require_isolation`` run inside a hardened, resource-limited container
with no host mounts (AGENTS.md §8.3).
"""

import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass

from .exceptions import ToolExecutionError, ToolTimeoutError


@dataclass(frozen=True)
class SandboxSpec:
    command: list[str]
    env: dict[str, str]
    timeout_seconds: int
    max_output_bytes: int
    memory_mb: int = 512
    cpus: float = 1.0
    container_image: str | None = None
    container_network: str = "none"
    container_name: str | None = None


@dataclass(frozen=True)
class SandboxResult:
    exit_code: int
    stdout: bytes
    stderr: bytes
    truncated: bool


def _limit_output(stdout: bytes, stderr: bytes, max_bytes: int) -> tuple[bytes, bytes, bool]:
    truncated = len(stdout) > max_bytes or len(stderr) > max_bytes
    return stdout[:max_bytes], stderr[:max_bytes], truncated


class LocalSandbox:
    """Runs a process directly with a filtered environment, timeout, and output cap."""

    def run(self, spec: SandboxSpec) -> SandboxResult:
        try:
            # Run in an isolated scratch directory so tools cannot write into
            # the repository/working directory of the worker process.
            with tempfile.TemporaryDirectory(prefix="metis-tool-") as workdir:
                completed = subprocess.run(
                    spec.command,
                    env=spec.env,
                    cwd=workdir,
                    capture_output=True,
                    shell=False,
                    timeout=spec.timeout_seconds,
                    check=False,
                )
        except subprocess.TimeoutExpired as exc:
            raise ToolTimeoutError(
                f"Tool timed out after {spec.timeout_seconds}s."
            ) from exc
        except FileNotFoundError as exc:
            raise ToolExecutionError(
                f"Executable '{spec.command[0]}' not found on worker host."
            ) from exc

        stdout, stderr, truncated = _limit_output(
            completed.stdout, completed.stderr, spec.max_output_bytes
        )
        return SandboxResult(
            exit_code=completed.returncode,
            stdout=stdout,
            stderr=stderr,
            truncated=truncated,
        )


class DockerSandbox:
    """Runs a process inside a hardened container.

    No host paths are mounted. Capabilities are dropped, the root filesystem is
    read-only (with a small tmpfs), and memory/CPU/PID limits are enforced.
    """

    def __init__(self, docker_bin: str = "docker") -> None:
        self.docker_bin = docker_bin

    def is_available(self) -> bool:
        """Return whether the Docker CLI and daemon are usable on this host.

        Used only when an explicit trusted-local fallback is eligible; normal
        Docker execution still fails through ``run`` with its existing errors.
        """
        if shutil.which(self.docker_bin) is None:
            return False
        try:
            completed = subprocess.run(
                [self.docker_bin, "info"],
                capture_output=True,
                shell=False,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return completed.returncode == 0

    def build_command(self, spec: SandboxSpec) -> list[str]:
        if not spec.container_image:
            raise ToolExecutionError("Docker isolation requires a container_image.")

        name = spec.container_name or f"metis-{uuid.uuid4().hex[:12]}"
        command = [
            self.docker_bin,
            "run",
            "--rm",
            "--name",
            name,
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=256",
            f"--memory={spec.memory_mb}m",
            f"--cpus={spec.cpus}",
            f"--network={spec.container_network}",
            "--read-only",
            "--tmpfs=/tmp:rw,noexec,nosuid,size=64m",
        ]

        # Pass environment variables by name only; values stay out of argv and
        # are sourced from the already-filtered subprocess environment.
        for key in sorted(spec.env):
            if key == "PATH":
                continue
            command.extend(["-e", key])

        command.extend([spec.container_image, *spec.command])
        return command

    def run(self, spec: SandboxSpec) -> SandboxResult:
        command = self.build_command(spec)
        name = command[command.index("--name") + 1]

        try:
            completed = subprocess.run(
                command,
                env=spec.env,
                capture_output=True,
                shell=False,
                timeout=spec.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            # The docker client may have been killed while the container keeps
            # running; remove it explicitly so it cannot outlive the invocation.
            subprocess.run(
                [self.docker_bin, "rm", "-f", name],
                capture_output=True,
                check=False,
            )
            raise ToolTimeoutError(
                f"Sandboxed tool timed out after {spec.timeout_seconds}s."
            ) from exc
        except FileNotFoundError as exc:
            raise ToolExecutionError(
                f"Docker executable '{self.docker_bin}' not found on worker host."
            ) from exc

        stdout, stderr, truncated = _limit_output(
            completed.stdout, completed.stderr, spec.max_output_bytes
        )
        return SandboxResult(
            exit_code=completed.returncode,
            stdout=stdout,
            stderr=stderr,
            truncated=truncated,
        )
