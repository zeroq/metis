import hashlib

import pytest
from apps.engagements.models import Engagement, ScopeRule
from apps.evidence.models import EvidenceArtifact
from apps.evidence.storage import LocalEvidenceStorage
from apps.executions.models import ToolInvocation
from apps.gitstore.catalog import LoadedArtifact
from django.contrib.auth import get_user_model
from runtime.tools.exceptions import (
    ToolExecutionError,
    ToolPolicyViolation,
    ToolTimeoutError,
)
from runtime.tools.executor import ToolExecutor, ToolInvocationRequest
from runtime.tools.mcp import McpToolResult
from runtime.tools.sandbox import DockerSandbox, SandboxResult

User = get_user_model()


class FakeCatalog:
    def __init__(self, *tools):
        self._tools = {tool.artifact_id: tool for tool in tools}

    def load_tools(self):
        return self._tools


class StubSandbox:
    def __init__(self, result=None, error=None):
        self.result = result or SandboxResult(0, b"", b"", False)
        self.error = error
        self.specs = []

    def run(self, spec):
        self.specs.append(spec)
        if self.error is not None:
            raise self.error
        return self.result


class UnavailableDockerSandbox(StubSandbox):
    def __init__(self):
        super().__init__()
        self.availability_checks = 0

    def is_available(self):
        self.availability_checks += 1
        return False

    def run(self, spec):
        self.specs.append(spec)
        raise ToolExecutionError("Docker executable 'docker' not found on worker host.")


def trusted_docker_tool(tool_id="fake-cli", **kwargs):
    tool = cli_tool(tool_id, isolation="docker", **kwargs)
    tool["execution"]["trusted_local_fallback"] = True
    return tool


def loaded(tool_id, data):
    return LoadedArtifact(
        artifact_id=tool_id,
        version=data["version"],
        relative_path=f"tools/{tool_id}.yaml",
        git_commit_hash="a" * 40,
        data=data,
    )


def cli_tool(
    tool_id="fake-cli",
    *,
    isolation="local",
    requires_scope_check=True,
    requires_approval=False,
    allowed_args=None,
    timeout=60,
    output=4096,
):
    data = {
        "id": tool_id,
        "version": "1.0.0",
        "name": "Fake CLI Tool",
        "kind": "cli",
        "description": "Deterministic test tool.",
        "requires_scope_check": requires_scope_check,
        "requires_approval": requires_approval,
        "execution": {
            "command": ["echo"],
            "allowed_args": allowed_args or [],
            "isolation": isolation,
            "env_allowlist": [],
            "timeout_seconds": timeout,
            "max_output_bytes": output,
        },
    }
    if isolation == "docker":
        data["execution"].update(
            {
                "container_image": "fake/tool:latest",
                "container_network": "bridge",
            }
        )
    return data


def mcp_tool(
    tool_id="fake-mcp",
    *,
    requires_scope_check=True,
    requires_approval=False,
):
    return {
        "id": tool_id,
        "version": "1.0.0",
        "name": "Fake MCP Tool",
        "kind": "mcp_stdio",
        "description": "Deterministic test MCP server.",
        "requires_scope_check": requires_scope_check,
        "requires_approval": requires_approval,
        "execution": {
            "command": ["fake-mcp-server"],
            "allowed_mcp_tools": ["fetch"],
            "arguments_schema": {
                "type": "object",
                "required": ["url"],
                "additionalProperties": False,
                "properties": {"url": {"type": "string", "pattern": "^https?://"}},
            },
            "scope_argument_paths": ["url"],
            "isolation": "local",
            "env_allowlist": [],
            "timeout_seconds": 30,
            "max_output_bytes": 4096,
        },
    }


def make_engagement(allowed_tools, policy=None):
    user = User.objects.create_user(username="op1")
    engagement = Engagement.objects.create(
        slug="policy-test",
        name="Policy Test Engagement",
        status=Engagement.Status.ACTIVE,
        allowed_tools=allowed_tools,
        created_by=user,
    )
    if policy is not None:
        engagement.execution_policy = policy
        engagement.save(update_fields=["execution_policy"])
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.DOMAIN,
        pattern="inscope.example.local",
        added_by=user,
    )
    return engagement


@pytest.fixture
def active_engagement(db):
    return make_engagement(
        ["httpx", "mcp.fetch", "fake-cli", "fake-mcp", "fake-approved", "fake-docker"]
    )


@pytest.fixture
def storage(tmp_path):
    return LocalEvidenceStorage(base_dir=tmp_path)


# --- Real catalog policy checks (existing behavior) -------------------------


def test_executor_blocks_out_of_scope_target(active_engagement):
    executor = ToolExecutor(active_engagement)
    req = ToolInvocationRequest(
        tool_id="httpx",
        targets=["https://evil-out-of-scope.local"],
    )
    with pytest.raises(ToolPolicyViolation, match="Scope check failed"):
        executor.execute(req)


def test_executor_blocks_unlisted_tool_and_mcp_subtool(active_engagement):
    executor = ToolExecutor(active_engagement)

    with pytest.raises(ToolPolicyViolation, match="not enabled"):
        executor.execute(ToolInvocationRequest(tool_id="nmap", targets=["inscope.example.local"]))

    with pytest.raises(ToolPolicyViolation, match="MCP sub-tool"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="mcp.fetch",
                targets=["https://example.local"],
                mcp_tool_name="dangerous_write",
            )
        )


def test_executor_strips_host_secrets_from_subprocess_env(active_engagement, monkeypatch):
    monkeypatch.setenv("DJANGO_SECRET_KEY", "super-secret-value")
    executor = ToolExecutor(active_engagement)

    env = executor._build_isolated_env(allowlist=[])
    assert "DJANGO_SECRET_KEY" not in env


# --- Audit and evidence capture --------------------------------------------


def test_successful_invocation_is_audited_and_evidence_captured(
    active_engagement, storage, tmp_path
):
    sandbox = StubSandbox(SandboxResult(0, b"stdout-data", b"stderr-data", False))
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-cli", cli_tool())),
        evidence_storage=storage,
    )
    executor.local_sandbox = sandbox

    result = executor.execute(
        ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
    )

    assert result.exit_code == 0
    assert result.stdout == "stdout-data"
    assert result.invocation_id is not None

    invocation = ToolInvocation.objects.get(id=result.invocation_id)
    assert invocation.status == ToolInvocation.Status.SUCCEEDED
    assert invocation.transport == ToolInvocation.Transport.CLI
    assert invocation.tool_version == "1.0.0"
    assert invocation.catalog_commit_hash == "a" * 40
    assert invocation.targets == ["inscope.example.local"]
    assert invocation.exit_code == 0
    assert invocation.finished_at is not None

    assert invocation.stdout_sha256 == hashlib.sha256(b"stdout-data").hexdigest()
    assert invocation.stderr_sha256 == hashlib.sha256(b"stderr-data").hexdigest()
    assert storage.read_bytes(
        invocation.stdout_ref, expected_sha256=invocation.stdout_sha256
    ) == b"stdout-data"
    assert storage.read_bytes(
        invocation.stderr_ref, expected_sha256=invocation.stderr_sha256
    ) == b"stderr-data"

    artifacts = {
        item.provenance["stream"]: item
        for item in EvidenceArtifact.objects.filter(tool_invocation=invocation)
    }
    assert set(artifacts) == {"stdout", "stderr"}
    stdout_artifact = artifacts["stdout"]
    stderr_artifact = artifacts["stderr"]
    assert stdout_artifact.artifact_type == EvidenceArtifact.ArtifactType.TOOL_OUTPUT
    assert stdout_artifact.capture_source == EvidenceArtifact.CaptureSource.TOOL
    assert stdout_artifact.storage_ref == invocation.stdout_ref
    assert stdout_artifact.sha256 == invocation.stdout_sha256
    assert stderr_artifact.storage_ref == invocation.stderr_ref
    assert stderr_artifact.sha256 == invocation.stderr_sha256


def test_blocked_invocation_is_audited(active_engagement, storage):
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-cli", cli_tool())),
        evidence_storage=storage,
    )
    executor.local_sandbox = StubSandbox()

    with pytest.raises(ToolPolicyViolation, match="Scope check failed"):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-cli", targets=["https://evil.example.net"])
        )
    assert executor.local_sandbox.specs == []

    invocation = ToolInvocation.objects.get()
    assert invocation.status == ToolInvocation.Status.BLOCKED
    assert "Scope check failed" in invocation.error_message
    assert invocation.finished_at is not None


def test_unknown_tool_is_audited_as_blocked(active_engagement, storage):
    executor = ToolExecutor(active_engagement, catalog=FakeCatalog(), evidence_storage=storage)

    with pytest.raises(ToolPolicyViolation, match="Unknown tool"):
        executor.execute(
            ToolInvocationRequest(tool_id="ghost-tool", targets=["inscope.example.local"])
        )

    invocation = ToolInvocation.objects.get()
    assert invocation.tool_id == "ghost-tool"
    assert invocation.status == ToolInvocation.Status.BLOCKED


def test_nonzero_exit_and_timeout_are_audited(active_engagement, storage):
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-cli", cli_tool())),
        evidence_storage=storage,
    )
    executor.local_sandbox = StubSandbox(SandboxResult(2, b"", b"error", False))

    result = executor.execute(
        ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
    )
    invocation = ToolInvocation.objects.get(id=result.invocation_id)
    assert invocation.status == ToolInvocation.Status.FAILED
    assert invocation.exit_code == 2

    executor.local_sandbox = StubSandbox(error=ToolTimeoutError("timed out"))
    with pytest.raises(ToolTimeoutError):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
        )
    timed_out = ToolInvocation.objects.exclude(id=invocation.id).get()
    assert timed_out.status == ToolInvocation.Status.TIMED_OUT


# --- Model input cannot bypass policy --------------------------------------


def test_model_supplied_arguments_are_restricted_to_the_manifest_allowlist(
    active_engagement, storage
):
    tool = cli_tool(
        allowed_args=[
            {"flag": "-rate-limit", "value": {"type": "integer", "minimum": 1, "maximum": 150}}
        ]
    )
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-cli", tool)),
        evidence_storage=storage,
    )
    sandbox = StubSandbox()
    executor.local_sandbox = sandbox

    result = executor.execute(
        ToolInvocationRequest(
            tool_id="fake-cli",
            targets=["inscope.example.local"],
            args=["-rate-limit", "100"],
        )
    )
    assert result.exit_code == 0
    assert sandbox.specs[0].command == [
        "echo",
        "-rate-limit",
        "100",
        "inscope.example.local",
    ]

    for bad_args in (
        ["--output=/tmp/pwn"],
        ["-rate-limit", "999"],
        ["-rate-limit", "1", "positional"],
        ["inscope.example.local"],
        ["-rate-limit", "1\n2"],
    ):
        with pytest.raises(ToolPolicyViolation):
            executor.execute(
                ToolInvocationRequest(
                    tool_id="fake-cli",
                    targets=["inscope.example.local"],
                    args=bad_args,
                )
            )


def test_targets_cannot_smuggle_flags_or_multiple_tokens(active_engagement, storage):
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-cli", cli_tool())),
        evidence_storage=storage,
    )
    executor.local_sandbox = StubSandbox()

    for bad_target in (
        "--output=/tmp/pwn",
        "https://inscope.example.local --extra",
        "inscope.example.local\n--extra",
        "-sV",
    ):
        with pytest.raises(ToolPolicyViolation, match="Scope check failed"):
            executor.execute(
                ToolInvocationRequest(tool_id="fake-cli", targets=[bad_target])
            )

    assert executor.local_sandbox.specs == []


def test_max_targets_policy_is_enforced(active_engagement, storage):
    active_engagement.execution_policy = {"max_targets": 1}
    active_engagement.save(update_fields=["execution_policy"])
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-cli", cli_tool())),
        evidence_storage=storage,
    )

    with pytest.raises(ToolPolicyViolation, match="Too many targets"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="fake-cli",
                targets=["inscope.example.local", "https://inscope.example.local"],
            )
        )


def test_mcp_arguments_cannot_switch_to_an_out_of_scope_target(
    active_engagement, storage, monkeypatch
):
    calls = []
    monkeypatch.setattr(
        "runtime.tools.executor.call_mcp_tool",
        lambda **kwargs: calls.append(kwargs)
        or McpToolResult(text="mcp-output", is_error=False, raw={}),
    )
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-mcp", mcp_tool())),
        evidence_storage=storage,
    )

    # A valid in-scope target does not authorize a different URL in mcp_arguments.
    with pytest.raises(ToolPolicyViolation, match="Scope check failed"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="fake-mcp",
                targets=["https://inscope.example.local"],
                mcp_tool_name="fetch",
                mcp_arguments={"url": "https://evil.example.net"},
            )
        )
    assert calls == []

    with pytest.raises(ToolPolicyViolation, match="failed validation"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="fake-mcp",
                targets=["https://inscope.example.local"],
                mcp_tool_name="fetch",
                mcp_arguments={"url": "file:///etc/passwd"},
            )
        )
    assert calls == []

    result = executor.execute(
        ToolInvocationRequest(
            tool_id="fake-mcp",
            targets=[],
            mcp_tool_name="fetch",
            mcp_arguments={"url": "https://inscope.example.local/path"},
        )
    )
    assert result.stdout == "mcp-output"
    assert len(calls) == 1
    invocation = ToolInvocation.objects.get(id=result.invocation_id)
    assert invocation.transport == ToolInvocation.Transport.MCP_STDIO
    assert invocation.mcp_tool_name == "fetch"
    assert invocation.status == ToolInvocation.Status.SUCCEEDED


def test_mcp_error_result_marks_invocation_failed(active_engagement, storage, monkeypatch):
    monkeypatch.setattr(
        "runtime.tools.executor.call_mcp_tool",
        lambda **kwargs: McpToolResult(text="server error", is_error=True, raw={}),
    )
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-mcp", mcp_tool())),
        evidence_storage=storage,
    )
    result = executor.execute(
        ToolInvocationRequest(
            tool_id="fake-mcp",
            targets=[],
            mcp_tool_name="fetch",
            mcp_arguments={"url": "https://inscope.example.local"},
        )
    )
    assert result.exit_code == 1
    assert result.stderr == "server error"
    assert ToolInvocation.objects.get(id=result.invocation_id).status == (
        ToolInvocation.Status.FAILED
    )


def test_approval_gate_cannot_be_satisfied_by_model_arguments(active_engagement, storage):
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(
            loaded("fake-approved", cli_tool("fake-approved", requires_approval=True))
        ),
        evidence_storage=storage,
    )
    executor.local_sandbox = StubSandbox()

    # Unknown model flags are rejected before execution.
    with pytest.raises(ToolPolicyViolation, match="not allowed"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="fake-approved",
                targets=["inscope.example.local"],
                args=["--approved", "true"],
            )
        )

    # Absence of an explicit human approval flag blocks execution.
    with pytest.raises(ToolPolicyViolation, match="requires explicit human approval"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="fake-approved",
                targets=["inscope.example.local"],
            )
        )
    assert executor.local_sandbox.specs == []

    result = executor.execute(
        ToolInvocationRequest(
            tool_id="fake-approved",
            targets=["inscope.example.local"],
            approved=True,
        )
    )
    assert result.exit_code == 0
    assert ToolInvocation.objects.get(id=result.invocation_id).approved is True


# --- Policy limits and isolation -------------------------------------------


def test_per_engagement_policy_caps_timeout_and_output(active_engagement, storage):
    active_engagement.execution_policy = {
        "max_timeout_seconds": 5,
        "max_output_bytes": 2048,
    }
    active_engagement.save(update_fields=["execution_policy"])
    sandbox = StubSandbox()
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-cli", cli_tool(timeout=120, output=4096))),
        evidence_storage=storage,
    )
    executor.local_sandbox = sandbox

    executor.execute(
        ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
    )
    assert sandbox.specs[0].timeout_seconds == 5
    assert sandbox.specs[0].max_output_bytes == 2048


def test_engagement_can_require_docker_isolation(active_engagement, storage):
    active_engagement.execution_policy = {"require_isolation": True}
    active_engagement.save(update_fields=["execution_policy"])
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-cli", cli_tool(isolation="local"))),
        evidence_storage=storage,
    )

    with pytest.raises(ToolPolicyViolation, match="must run isolated"):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
        )


def test_global_setting_can_require_isolation(db, storage):
    engagement = make_engagement(["fake-cli"])
    executor = ToolExecutor(
        engagement,
        catalog=FakeCatalog(loaded("fake-cli", cli_tool(isolation="local"))),
        evidence_storage=storage,
        global_require_isolation=True,
    )

    with pytest.raises(ToolPolicyViolation, match="must run isolated"):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
        )


def test_docker_tool_is_dispatched_to_docker_sandbox(active_engagement, storage):
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-docker", cli_tool("fake-docker", isolation="docker"))),
        evidence_storage=storage,
    )
    docker = StubSandbox(SandboxResult(0, b"docker-out", b"", False))
    local = StubSandbox()
    executor.docker_sandbox = docker
    executor.local_sandbox = local

    result = executor.execute(
        ToolInvocationRequest(tool_id="fake-docker", targets=["inscope.example.local"])
    )

    assert result.stdout == "docker-out"
    assert len(docker.specs) == 1
    assert docker.specs[0].container_image == "fake/tool:latest"
    assert docker.specs[0].container_network == "bridge"
    assert local.specs == []


def test_disabled_transport_is_rejected(active_engagement, storage):
    active_engagement.execution_policy = {"allowed_kinds": ["mcp_stdio"]}
    active_engagement.save(update_fields=["execution_policy"])
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-cli", cli_tool())),
        evidence_storage=storage,
    )

    with pytest.raises(ToolPolicyViolation, match="disabled"):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
        )


# --- Trusted local adapter fallback (#79) ----------------------------------


def test_trusted_local_fallback_runs_when_docker_unavailable_and_records_provenance(
    active_engagement, storage, monkeypatch
):
    monkeypatch.setenv("DJANGO_SECRET_KEY", "super-secret-value")
    active_engagement.execution_policy = {
        "max_timeout_seconds": 5,
        "max_output_bytes": 2048,
    }
    active_engagement.save(update_fields=["execution_policy"])
    docker = UnavailableDockerSandbox()
    local = StubSandbox(SandboxResult(0, b"local-out", b"local-err", False))
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(
            loaded(
                "fake-cli",
                trusted_docker_tool(timeout=120, output=4096),
            )
        ),
        evidence_storage=storage,
        trusted_local_fallback=True,
    )
    executor.docker_sandbox = docker
    executor.local_sandbox = local

    result = executor.execute(
        ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
    )

    assert result.isolation_mode == ToolInvocation.IsolationMode.LOCAL_TRUSTED_FALLBACK
    assert result.stdout == "local-out"
    assert docker.availability_checks == 1
    assert docker.specs == []
    assert len(local.specs) == 1
    assert local.specs[0].timeout_seconds == 5
    assert local.specs[0].max_output_bytes == 2048
    assert "DJANGO_SECRET_KEY" not in local.specs[0].env

    invocation = ToolInvocation.objects.get(id=result.invocation_id)
    assert invocation.status == ToolInvocation.Status.SUCCEEDED
    assert invocation.isolation_mode == ToolInvocation.IsolationMode.LOCAL_TRUSTED_FALLBACK
    assert invocation.stdout_ref
    artifact = EvidenceArtifact.objects.get(storage_ref=invocation.stdout_ref)
    assert artifact.provenance["execution_isolation"] == "local_trusted_fallback"


def test_trusted_local_fallback_is_opt_in_and_manifest_scoped(db, storage):
    engagement = make_engagement(["fake-cli"])
    # Explicit runtime opt-in with a manifest that permits fallback.
    docker = UnavailableDockerSandbox()
    local = StubSandbox(SandboxResult(0, b"ok", b"", False))
    executor = ToolExecutor(
        engagement,
        catalog=FakeCatalog(loaded("fake-cli", trusted_docker_tool())),
        evidence_storage=storage,
        trusted_local_fallback=True,
    )
    executor.docker_sandbox = docker
    executor.local_sandbox = local
    result = executor.execute(
        ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
    )
    assert result.isolation_mode == "local_trusted_fallback"
    assert len(local.specs) == 1

    # Without the runtime opt-in, Docker is attempted and unavailable fails closed.
    no_opt_in = ToolExecutor(
        engagement,
        catalog=FakeCatalog(loaded("fake-cli", trusted_docker_tool())),
        evidence_storage=storage,
        docker_bin="metis-missing-docker-binary",
        trusted_local_fallback=False,
    )
    no_opt_in.local_sandbox = StubSandbox()
    with pytest.raises(ToolExecutionError, match="metis-missing-docker-binary"):
        no_opt_in.execute(
            ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
        )
    assert no_opt_in.local_sandbox.specs == []

    # A Docker manifest that does not declare trusted_local_fallback never falls back.
    docker2 = StubSandbox(SandboxResult(0, b"docker-out", b"", False))
    local2 = StubSandbox()
    unflagged = ToolExecutor(
        engagement,
        catalog=FakeCatalog(
            loaded("fake-cli", cli_tool("fake-cli", isolation="docker"))
        ),
        evidence_storage=storage,
        trusted_local_fallback=True,
    )
    unflagged.docker_sandbox = docker2
    unflagged.local_sandbox = local2
    unflagged_result = unflagged.execute(
        ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
    )
    assert unflagged_result.isolation_mode == ToolInvocation.IsolationMode.DOCKER
    assert len(docker2.specs) == 1
    assert local2.specs == []


@pytest.mark.parametrize("policy_requires", [True, False])
def test_trusted_local_fallback_cannot_override_isolation_requirement(
    db, storage, policy_requires
):
    engagement = make_engagement(["fake-cli"])
    if policy_requires:
        engagement.execution_policy = {"require_isolation": True}
        engagement.save(update_fields=["execution_policy"])
    docker = UnavailableDockerSandbox()
    local = StubSandbox()
    executor = ToolExecutor(
        engagement,
        catalog=FakeCatalog(loaded("fake-cli", trusted_docker_tool())),
        evidence_storage=storage,
        trusted_local_fallback=True,
        global_require_isolation=not policy_requires,
    )
    executor.docker_sandbox = docker
    executor.local_sandbox = local

    # Isolation policy disables trusted fallback: Docker is attempted and its
    # unavailability fails closed instead of running locally.
    with pytest.raises(ToolExecutionError, match="not found on worker host"):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
        )
    assert len(docker.specs) == 1
    assert docker.availability_checks == 0
    assert local.specs == []
    invocation = ToolInvocation.objects.get()
    assert invocation.status == ToolInvocation.Status.FAILED
    assert invocation.isolation_mode == ToolInvocation.IsolationMode.DOCKER


def test_trusted_local_fallback_preserves_scope_allowlist_and_approval(
    active_engagement, storage
):
    docker = UnavailableDockerSandbox()
    local = StubSandbox()
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(
            loaded("fake-cli", trusted_docker_tool()),
            loaded("fake-other", trusted_docker_tool("fake-other")),
            loaded(
                "fake-approved",
                trusted_docker_tool("fake-approved", requires_approval=True),
            ),
        ),
        evidence_storage=storage,
        trusted_local_fallback=True,
    )
    executor.docker_sandbox = docker
    executor.local_sandbox = local

    with pytest.raises(ToolPolicyViolation, match="Scope check failed"):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-cli", targets=["https://evil.example.net"])
        )
    with pytest.raises(ToolPolicyViolation, match="not enabled"):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-other", targets=["inscope.example.local"])
        )
    with pytest.raises(ToolPolicyViolation, match="not allowed"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="fake-cli",
                targets=["inscope.example.local"],
                args=["--escape"],
            )
        )
    with pytest.raises(ToolPolicyViolation, match="requires explicit human approval"):
        executor.execute(
            ToolInvocationRequest(
                tool_id="fake-approved", targets=["inscope.example.local"]
            )
        )
    assert local.specs == []

    result = executor.execute(
        ToolInvocationRequest(
            tool_id="fake-approved",
            targets=["inscope.example.local"],
            approved=True,
        )
    )
    assert result.isolation_mode == "local_trusted_fallback"
    assert len(local.specs) == 1


def test_trusted_local_fallback_still_enforces_target_rate_limit(
    active_engagement, storage
):
    active_engagement.execution_policy = {"max_requests_per_second_per_target": 1}
    active_engagement.save(update_fields=["execution_policy"])
    docker = UnavailableDockerSandbox()
    local = StubSandbox(SandboxResult(0, b"ok", b"", False))
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-cli", trusted_docker_tool())),
        evidence_storage=storage,
        trusted_local_fallback=True,
    )
    executor.docker_sandbox = docker
    executor.local_sandbox = local

    executor.execute(
        ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
    )
    with pytest.raises(ToolPolicyViolation, match="rate limit exceeded"):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
        )
    assert len(local.specs) == 1


def test_trusted_local_fallback_respects_required_egress_proxy(
    active_engagement, storage, settings
):
    settings.METIS_EGRESS_PROXY_REQUIRED = True
    settings.METIS_EGRESS_PROXY_URL = ""
    tool = trusted_docker_tool()
    tool["execution"]["container_network"] = "none"
    docker = UnavailableDockerSandbox()
    local = StubSandbox()
    executor = ToolExecutor(
        active_engagement,
        catalog=FakeCatalog(loaded("fake-cli", tool)),
        evidence_storage=storage,
        trusted_local_fallback=True,
    )
    executor.docker_sandbox = docker
    executor.local_sandbox = local

    with pytest.raises(ToolPolicyViolation, match="Egress configuration blocked"):
        executor.execute(
            ToolInvocationRequest(tool_id="fake-cli", targets=["inscope.example.local"])
        )
    assert local.specs == []
    invocation = ToolInvocation.objects.get()
    assert invocation.status == ToolInvocation.Status.BLOCKED
    assert invocation.isolation_mode == "local_trusted_fallback"


def test_docker_sandbox_is_available_detects_missing_binary():
    assert DockerSandbox("metis-missing-docker-binary").is_available() is False
