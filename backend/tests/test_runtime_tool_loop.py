import json
from types import SimpleNamespace

import pytest
from apps.agents.models import AgentMessage, AgentRun
from apps.engagements.models import Engagement, ScopeRule
from apps.events.models import Event
from apps.evidence.models import EvidenceArtifact
from apps.executions.models import ToolInvocation
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from runtime.orchestration.tool_bridge import (
    ToolCallInputError,
    build_tool_definitions,
    build_tool_invocation_request,
)
from runtime.providers.base import (
    CompletionResponse,
    ProviderCapabilities,
    ProviderInfo,
    ProviderRole,
    ToolCall,
    ToolMessage,
    Usage,
)
from runtime.tools.sandbox import SandboxResult
from runtime.worker import Worker

User = get_user_model()


class ScriptedToolProvider:
    def __init__(self, handler, *, model="fake-tool-model"):
        self.handler = handler
        self.model = model
        self.requests = []
        self.calls = 0
        self.config = SimpleNamespace(
            provider_id=ProviderRole.OPENAI_COMPATIBLE,
            default_model=model,
            base_url="https://example.invalid/v1",
        )

    def discover(self):
        return ProviderInfo(
            provider_id=ProviderRole.OPENAI_COMPATIBLE,
            model=self.model,
            capabilities=ProviderCapabilities(
                streaming=False,
                tool_calling=True,
                structured_output=True,
            ),
            name="Scripted Tool Provider",
        )

    def complete(self, request):
        self.calls += 1
        self.requests.append(request)
        return self.handler(request, self.calls)


def _engagement(people):
    engagement = Engagement.objects.create(
        slug="tool-loop-eng",
        name="Tool Loop Engagement",
        status=Engagement.Status.ACTIVE,
        allowed_tools=["httpx", "mcp.fetch"],
        created_by=people["lead"],
    )
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.DOMAIN,
        pattern="inscope.example.local",
        added_by=people["lead"],
    )
    return engagement


def _task(engagement, **kwargs):
    return Task.objects.create(
        engagement=engagement,
        title=kwargs.pop("title", "Probe target"),
        assigned_agent="recon-agent",
        timeout_seconds=kwargs.pop("timeout_seconds", 30),
        max_retries=kwargs.pop("max_retries", 0),
        **kwargs,
    )


def _worker(provider):
    return Worker(
        worker_id="tool-loop-worker",
        provider_factory=lambda: provider,
        poll_interval=0.01,
    )


@pytest.fixture
def people(db):
    return {"lead": User.objects.create_user(username="lead", password="pw")}


@pytest.fixture
def engagement(people):
    return _engagement(people)


@pytest.mark.django_db(transaction=True)
def test_recon_agent_executes_httpx_and_captures_evidence(
    engagement, settings, tmp_path, monkeypatch
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    sandbox_calls = []

    def fake_local_run(self, spec):
        sandbox_calls.append(spec)
        return SandboxResult(
            0,
            b'{"url":"https://inscope.example.local","status_code":200,"title":"Example"}',
            b"",
            False,
        )

    monkeypatch.setattr(
        "runtime.tools.sandbox.DockerSandbox.run", fake_local_run
    )
    task = _task(engagement)

    def handler(request, call_number):
        if call_number == 1:
            return CompletionResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="call-1",
                        name="httpx",
                        arguments={
                            "targets": ["https://inscope.example.local"],
                            "args": ["-rate-limit", "10"],
                        },
                    )
                ],
                usage=Usage(prompt_tokens=20, completion_tokens=10, total_tokens=30),
                model="fake-tool-model",
                finish_reason="tool_calls",
            )
        tool_message = next(
            message
            for message in request.messages
            if isinstance(message, ToolMessage)
        )
        tool_payload = json.loads(tool_message.content)
        return CompletionResponse(
            content=json.dumps(
                {
                    "summary": "Target returned HTTP 200",
                    "observations": [
                        {
                            "status_code": 200,
                            "url": "https://inscope.example.local",
                            "tool_invocation_ids": [
                                tool_payload["invocation_id"]
                            ],
                            "evidence_refs": [tool_payload["stdout_ref"]],
                        }
                    ],
                }
            ),
            usage=Usage(prompt_tokens=30, completion_tokens=12, total_tokens=42),
            model="fake-tool-model",
            finish_reason="stop",
        )

    provider = ScriptedToolProvider(handler)
    worker = _worker(provider)
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task)
    assert task.status == Task.Status.COMPLETED
    assert run.status == AgentRun.Status.COMPLETED
    assert provider.calls == 2
    assert run.usage["total_tokens"] == 72

    # The model received validated tool schemas and the tool result in turn 2.
    first_request = provider.requests[0]
    assert first_request.tool_choice == "auto"
    assert first_request.response_format is None
    assert [tool["name"] for tool in first_request.tools] == [
        "dns__lookup",
        "subdomain__discover",
        "nmap",
        "nmap__service",
        "tls__inspect",
        "httpx",
        "http__surface",
        "mcp__fetch",
    ]
    httpx_def = next(tool for tool in first_request.tools if tool["name"] == "httpx")
    assert "targets" in httpx_def["parameters"]["required"]
    second_request = provider.requests[1]
    tool_messages = [m for m in second_request.messages if isinstance(m, ToolMessage)]
    assert len(tool_messages) == 1
    assert tool_messages[0].tool_call_id == "call-1"
    assert "succeeded" in tool_messages[0].content
    assert "invocation_id" in tool_messages[0].content

    # Tool execution is audited, scoped, sandboxed, and evidenced.
    assert len(sandbox_calls) == 1
    assert sandbox_calls[0].command == [
        "httpx",
        "-silent",
        "-json",
        "-status-code",
        "-title",
        "-web-server",
        "-tech-detect",
        "-tls-grab",
        "-follow-redirects",
        "-max-redirects",
        "3",
        "-location",
        "-rate-limit",
        "10",
        "-u",
        "https://inscope.example.local",
    ]
    invocation = ToolInvocation.objects.get(task_id=task.id)
    assert invocation.agent_run_id == run.id
    assert invocation.tool_id == "httpx"
    assert invocation.status == ToolInvocation.Status.SUCCEEDED
    assert invocation.targets == ["https://inscope.example.local"]
    assert invocation.arguments["args"] == ["-rate-limit", "10"]
    assert invocation.stdout_ref
    assert invocation.stdout_sha256

    stdout_evidence = EvidenceArtifact.objects.get(
        tool_invocation=invocation, provenance__stream="stdout"
    )
    assert stdout_evidence.storage_ref == invocation.stdout_ref
    assert stdout_evidence.agent_run_id == run.id
    assert stdout_evidence.task_id == task.id
    assert '"status_code":200' in (tmp_path / "evidence" / stdout_evidence.storage_ref).read_text()

    assert run.output["tool_invocation_ids"] == [str(invocation.id)]
    assert run.output["evidence_refs"] == [invocation.stdout_ref]
    assert run.output["tool_results"][0]["status"] == "succeeded"
    assert run.output["tool_results"][0]["invocation_id"] == str(invocation.id)
    assert run.output["structured_output"]["summary"] == "Target returned HTTP 200"

    assert Event.objects.filter(
        event_type="tool.call.succeeded",
        task_id=task.id,
        agent_run_id=run.id,
    ).exists()
    assert AgentMessage.objects.filter(
        agent_run=run,
        message_type="TASK_STATUS",
        payload__tool_id="httpx",
    ).exists()

    # Recon observations are published to the durable whiteboard with evidence:
    # one deterministic normalized tool observation and one model observation.
    observations = list(
        AgentMessage.objects.filter(agent_run=run, message_type="OBSERVATION")
    )
    assert len(observations) == 2
    observation = next(
        item
        for item in observations
        if item.payload["provenance"].get("source") == "model_observation"
    )
    normalized_observation = next(
        item
        for item in observations
        if item.payload["provenance"].get("source") == "tool_parser"
    )
    assert normalized_observation.payload["record_type"] == "http"
    assert normalized_observation.payload["provenance"]["tool_id"] == "httpx"
    assert normalized_observation.payload["provenance"]["invocation_id"] == str(
        invocation.id
    )
    assert normalized_observation.payload["summary"].startswith("HTTP 200")
    assert normalized_observation.payload["evidence_refs"] == [invocation.stdout_ref]
    assert observation.sender_type == AgentMessage.SenderType.AGENT
    assert observation.sender_name == "recon-agent"
    assert observation.task_id == task.id
    assert observation.payload["status_code"] == 200
    assert observation.payload["url"] == "https://inscope.example.local"
    assert "HTTP 200" in observation.payload["summary"]
    assert observation.payload["evidence_refs"] == run.output["evidence_refs"]
    assert observation.payload["provenance"]["agent_run_id"] == str(run.id)
    observation_events = list(
        Event.objects.filter(event_type="observation.created", agent_run_id=run.id)
    )
    assert len(observation_events) == 2
    observation_event = next(
        event
        for event in observation_events
        if event.payload["message_id"] == str(observation.id)
    )
    assert observation_event.payload["kind"] == "observation"
    assert observation_event.payload["message_id"] == str(observation.id)
    assert observation_event.payload["evidence_refs"] == run.output["evidence_refs"]
    assert observation_event.payload["summary"] == observation.payload["summary"]
    assert observation_event.task_id == task.id

    # Retrying publication for the same run does not duplicate messages/events.
    from apps.agents import services as agent_services

    agent_services.publish_run_observations(run=run, output=run.output)
    agent_services.publish_run_observations(run=run, output=run.output)
    agent_services.publish_tool_observations(
        run=run, normalized=run.output["tool_results"][0]["normalized"]
    )
    assert AgentMessage.objects.filter(
        agent_run=run, message_type="OBSERVATION"
    ).count() == 2
    assert Event.objects.filter(
        event_type="observation.created", agent_run_id=run.id
    ).count() == 2

    # The worker's post-run workflow materializes the attack surface and
    # enqueues a deduplicated follow-up discovery task automatically.
    from apps.targets.models import Endpoint, Target

    target = Target.objects.get(engagement=engagement, identifier="inscope.example.local")
    endpoint = Endpoint.objects.get(engagement=engagement, target=target)
    assert endpoint.scheme == "https"
    assert endpoint.path == "/"
    follow_up = Task.objects.get(
        engagement=engagement, assigned_agent="web-testing-agent"
    )
    assert follow_up.depends_on.filter(pk=task.pk).exists()
    assert follow_up.metadata["source_task_id"] == str(task.id)
    assert follow_up.metadata["endpoint_ids"] == [str(endpoint.id)]
    assert follow_up.metadata["evidence_refs"] == run.output["evidence_refs"]


@pytest.mark.django_db(transaction=True)
def test_out_of_scope_tool_call_is_blocked_audited_and_not_executed(
    engagement, settings, tmp_path, monkeypatch
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    sandbox_calls = []
    monkeypatch.setattr(
        "runtime.tools.sandbox.DockerSandbox.run",
        lambda self, spec: sandbox_calls.append(spec)
        or SandboxResult(0, b"should-not-run", b"", False),
    )
    task = _task(engagement, title="Attempt out-of-scope probe")

    def handler(request, call_number):
        if call_number == 1:
            return CompletionResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="call-bad",
                        name="httpx",
                        arguments={"targets": ["https://evil.example.net"]},
                    )
                ],
                model="fake-tool-model",
                finish_reason="tool_calls",
            )
        return CompletionResponse(
            content='{"summary":"Probe blocked by scope policy","limitations":["out of scope"]}',
            model="fake-tool-model",
            finish_reason="stop",
        )

    provider = ScriptedToolProvider(handler)
    worker = _worker(provider)
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task)
    assert task.status == Task.Status.COMPLETED
    assert sandbox_calls == []
    invocation = ToolInvocation.objects.get(task_id=task.id)
    assert invocation.status == ToolInvocation.Status.BLOCKED
    assert invocation.agent_run_id == run.id
    assert "Scope check failed" in invocation.error_message

    tool_message = next(
        m for m in provider.requests[1].messages if isinstance(m, ToolMessage)
    )
    assert "blocked" in tool_message.content
    assert "Scope check failed" in tool_message.content
    assert run.output["tool_results"][0]["status"] == "blocked"
    assert run.output["evidence_refs"] == []
    assert Event.objects.filter(
        event_type="tool.call.blocked", agent_run_id=run.id
    ).exists()
    assert not EvidenceArtifact.objects.filter(
        tool_invocation=invocation
    ).exists()


@pytest.mark.django_db(transaction=True)
def test_unknown_tool_and_malformed_arguments_are_blocked_without_execution(
    engagement, settings, tmp_path
):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    task = _task(engagement, title="Malformed tool calls")

    def handler(request, call_number):
        if call_number == 1:
            return CompletionResponse(
                content="",
                tool_calls=[
                    ToolCall(id="call-unknown", name="rm", arguments={"targets": ["/"]}),
                    ToolCall(
                        id="call-malformed",
                        name="httpx",
                        arguments={"targets": "https://inscope.example.local"},
                    ),
                ],
                model="fake-tool-model",
                finish_reason="tool_calls",
            )
        return CompletionResponse(
            content='{"summary":"Tool calls were blocked"}',
            model="fake-tool-model",
            finish_reason="stop",
        )

    provider = ScriptedToolProvider(handler)
    worker = _worker(provider)
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task)
    assert task.status == Task.Status.COMPLETED
    assert ToolInvocation.objects.count() == 0
    statuses = [item["status"] for item in run.output["tool_results"]]
    assert statuses == ["blocked", "blocked"]
    assert "Unknown tool" in run.output["tool_results"][0]["error"]
    assert "array of strings" in run.output["tool_results"][1]["error"]
    assert Event.objects.filter(
        event_type="tool.call.blocked", agent_run_id=run.id
    ).count() == 2


@pytest.mark.django_db(transaction=True)
def test_tool_call_round_limit_is_bounded(engagement, settings, tmp_path, monkeypatch):
    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    settings.METIS_RUNTIME_MAX_TOOL_ROUNDS = 1
    sandbox_calls = []
    monkeypatch.setattr(
        "runtime.tools.sandbox.DockerSandbox.run",
        lambda self, spec: sandbox_calls.append(spec)
        or SandboxResult(0, b"ok", b"", False),
    )
    task = _task(engagement, title="Looping model")

    def handler(request, call_number):
        return CompletionResponse(
            content="",
            tool_calls=[
                ToolCall(
                    id=f"call-{call_number}",
                    name="httpx",
                    arguments={"targets": ["https://inscope.example.local"]},
                )
            ],
            model="fake-tool-model",
            finish_reason="tool_calls",
        )

    provider = ScriptedToolProvider(handler)
    worker = _worker(provider)
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task)
    assert task.status == Task.Status.FAILED
    assert run.status == AgentRun.Status.FAILED
    assert "Tool call limit exceeded" in run.error_message
    assert len(sandbox_calls) == 1


def test_tool_bridge_builds_mcp_schema_and_maps_request():
    from apps.gitstore.catalog import LoadedArtifact

    tools = {
        "mcp.fetch": LoadedArtifact(
            artifact_id="mcp.fetch",
            version="1.1.0",
            relative_path="tools/mcp.fetch.yaml",
            git_commit_hash="a" * 40,
            data={
                "id": "mcp.fetch",
                "version": "1.1.0",
                "name": "MCP Web Fetch",
                "kind": "mcp_stdio",
                "description": "Controlled fetch.",
                "requires_scope_check": True,
                "requires_approval": False,
                "execution": {
                    "command": ["uvx", "mcp-server-fetch"],
                    "allowed_mcp_tools": ["fetch"],
                    "arguments_schema": {
                        "type": "object",
                        "required": ["url"],
                        "additionalProperties": False,
                        "properties": {"url": {"type": "string"}},
                    },
                    "scope_argument_paths": ["url"],
                    "isolation": "local",
                    "timeout_seconds": 30,
                    "max_output_bytes": 4096,
                },
            },
        )
    }
    definitions, name_map = build_tool_definitions(["mcp.fetch"], tools)
    assert name_map == {"mcp__fetch": "mcp.fetch"}
    assert definitions[0]["name"] == "mcp__fetch"
    assert definitions[0]["parameters"]["required"] == [
        "mcp_tool_name",
        "mcp_arguments",
    ]

    request = build_tool_invocation_request(
        ToolCall(
            id="call-1",
            name="mcp__fetch",
            arguments={
                "mcp_tool_name": "fetch",
                "mcp_arguments": {"url": "https://inscope.example.local"},
            },
        ),
        name_map=name_map,
        tools=tools,
        task_id="task-id",
        agent_run_id="run-id",
    )
    assert request.tool_id == "mcp.fetch"
    assert request.mcp_tool_name == "fetch"
    assert request.mcp_arguments == {"url": "https://inscope.example.local"}

    with pytest.raises(ToolCallInputError):
        build_tool_invocation_request(
            ToolCall(id="call-2", name="mcp__fetch", arguments={"url": "https://x"}),
            name_map=name_map,
            tools=tools,
            task_id="task-id",
            agent_run_id="run-id",
        )


class _ApprovalCatalog:
    """Real catalog plus one synthetic approval-gated tool for recon-agent."""

    def __init__(self):
        from apps.gitstore.catalog import CatalogRegistry
        from tests.test_tool_executor import cli_tool, loaded

        self._base = CatalogRegistry()
        self._fake = loaded(
            "fake-approved",
            cli_tool("fake-approved", requires_approval=True),
        )

    def load_tools(self):
        tools = dict(self._base.load_tools())
        tools["fake-approved"] = self._fake
        return tools

    def load_skills(self):
        return self._base.load_skills()

    def load_agents(self):
        from dataclasses import replace

        agents = dict(self._base.load_agents())
        recon = agents["recon-agent"]
        data = dict(recon.data)
        allowed = list(data.get("allowed_tools", []))
        if "fake-approved" not in allowed:
            allowed.append("fake-approved")
        data["allowed_tools"] = allowed
        agents["recon-agent"] = replace(recon, data=data)
        return agents

    def load_knowledge(self):
        return self._base.load_knowledge()


@pytest.mark.django_db(transaction=True)
def test_approval_gated_tool_pauses_and_resumes_after_human_approval(
    engagement, settings, tmp_path, monkeypatch
):
    from apps.approvals import services as approval_services
    from apps.approvals.models import ApprovalRequest
    from runtime.tools.sandbox import SandboxResult as _SandboxResult

    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    engagement.allowed_tools = ["httpx", "mcp.fetch", "fake-approved"]
    engagement.save(update_fields=["allowed_tools"])
    sandbox_calls = []
    monkeypatch.setattr(
        "runtime.tools.sandbox.LocalSandbox.run",
        lambda self, spec: sandbox_calls.append(spec)
        or _SandboxResult(0, b"approved-probe-output", b"", False),
    )
    task = _task(engagement, title="Approval-gated probe")

    def handler(request, call_number):
        if call_number == 1:
            return CompletionResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="call-approve",
                        name="fake-approved",
                        arguments={"targets": ["https://inscope.example.local"]},
                    )
                ],
                model="fake-tool-model",
                finish_reason="tool_calls",
            )
        return CompletionResponse(
            content='{"summary":"Approved probe completed"}',
            model="fake-tool-model",
            finish_reason="stop",
        )

    provider = ScriptedToolProvider(handler)
    worker = Worker(
        worker_id="approval-worker-1",
        provider_factory=lambda: provider,
        poll_interval=0.01,
        catalog=_ApprovalCatalog(),
    )
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)

    task.refresh_from_db()
    run = AgentRun.objects.get(task=task)
    approval = ApprovalRequest.objects.get(task=task)
    assert task.status == Task.Status.WAITING_FOR_APPROVAL
    assert run.status == AgentRun.Status.WAITING_FOR_APPROVAL
    assert approval.status == ApprovalRequest.Status.PENDING
    assert approval.tool_id == "fake-approved"
    assert approval.targets == ["https://inscope.example.local"]
    assert sandbox_calls == []
    assert provider.calls == 1
    assert run.metadata["pending_approval"]["approval_request_id"] == str(approval.id)
    assert run.metadata["runtime_state"]["messages"]
    assert Event.objects.filter(
        event_type="tool.call.waiting_for_approval", agent_run_id=run.id
    ).exists()

    approval_services.decide_approval_request(
        approval_request=approval,
        actor=engagement.created_by,
        decision="APPROVED",
        rationale="Approved exact in-scope probe.",
    )
    task.refresh_from_db()
    run.refresh_from_db()
    assert task.status == Task.Status.RUNNING
    assert run.status == AgentRun.Status.RUNNING
    assert run.lease_expires_at is None

    worker2 = Worker(
        worker_id="approval-worker-2",
        provider_factory=lambda: provider,
        poll_interval=0.01,
        catalog=_ApprovalCatalog(),
    )
    assert worker2.run_once() == 1
    assert worker2.wait_for_idle(timeout=10)

    task.refresh_from_db()
    run.refresh_from_db()
    assert task.status == Task.Status.COMPLETED
    assert run.status == AgentRun.Status.COMPLETED
    assert provider.calls == 2
    assert len(sandbox_calls) == 1
    invocation = ToolInvocation.objects.get(task_id=task.id)
    assert invocation.approved is True
    assert invocation.approval_request_id == approval.id
    assert invocation.status == ToolInvocation.Status.SUCCEEDED
    assert invocation.agent_run_id == run.id
    assert run.output["evidence_refs"] == [invocation.stdout_ref]
    assert run.output["structured_output"]["summary"] == "Approved probe completed"
    assert "pending_approval" not in run.metadata
    assert "runtime_state" not in run.metadata
    assert Event.objects.filter(
        event_type="agent_run.resumed", agent_run_id=run.id
    ).exists()
    second_request = provider.requests[1]
    tool_messages = [m for m in second_request.messages if isinstance(m, ToolMessage)]
    assert len(tool_messages) == 1
    assert tool_messages[0].tool_call_id == "call-approve"
    assert "succeeded" in tool_messages[0].content


@pytest.mark.django_db(transaction=True)
def test_poc_task_tool_invocation_and_evidence_link_finding_and_target(
    engagement, settings, tmp_path, monkeypatch
):
    import uuid

    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    monkeypatch.setattr(
        "runtime.tools.sandbox.DockerSandbox.run",
        lambda self, spec: SandboxResult(
            0, b'{"status_code":200}', b"", False
        ),
    )
    finding_id = uuid.uuid4()
    endpoint_id = uuid.uuid4()
    target_id = uuid.uuid4()
    task = Task.objects.create(
        engagement=engagement,
        title="Create reproducible test/PoC",
        assigned_agent="validation-agent",
        metadata={
            "poc_for_finding_id": str(finding_id),
            "finding_id": str(finding_id),
            "endpoint_id": str(endpoint_id),
            "target_id": str(target_id),
        },
    )

    def handler(request, call_number):
        if call_number == 1:
            return CompletionResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="poc-call-1",
                        name="httpx",
                        arguments={"targets": ["https://inscope.example.local"]},
                    )
                ],
                usage=Usage(prompt_tokens=5, completion_tokens=5, total_tokens=10),
                model="fake-tool-model",
                finish_reason="tool_calls",
            )
        return CompletionResponse(
            content=(
                '{"summary":"PoC validated",'
                '"poc_test":{"source":"print(1)","filename":"poc_test.py"},'
                '"test_result":{"result":"PASSED","rationale":"Tool confirmed it."}}'
            ),
            usage=Usage(prompt_tokens=5, completion_tokens=5, total_tokens=10),
            model="fake-tool-model",
            finish_reason="stop",
        )

    worker = _worker(ScriptedToolProvider(handler))
    assert worker.run_once() == 1
    assert worker.wait_for_idle(timeout=10)
    task.refresh_from_db()
    assert task.status == Task.Status.COMPLETED
    AgentRun.objects.get(task=task)
    invocation = ToolInvocation.objects.get(task_id=task.id)
    assert invocation.finding_id == finding_id
    assert invocation.endpoint_id == endpoint_id
    assert invocation.target_id == target_id
    stdout = EvidenceArtifact.objects.get(tool_invocation=invocation, provenance__stream="stdout")
    assert stdout.finding_id == finding_id
    assert stdout.endpoint_id == endpoint_id
    assert stdout.target_id == target_id


@pytest.mark.django_db(transaction=True)
def test_policy_designated_tool_gate_pauses_only_affected_branch_and_resumes(
    engagement, people, settings, tmp_path, monkeypatch
):
    from apps.approvals import services as approval_services
    from apps.approvals.models import ApprovalRequest

    settings.METIS_EVIDENCE_DIR = tmp_path / "evidence"
    engagement.autonomy_policy = {
        **(engagement.autonomy_policy or {}),
        "require_intrusive_action_approval": True,
        "approval_required_tools": ["httpx"],
    }
    engagement.save(update_fields=["autonomy_policy"])
    monkeypatch.setattr(
        "runtime.tools.sandbox.DockerSandbox.run",
        lambda self, spec: SandboxResult(
            0, b'{"url":"https://inscope.example.local","status_code":200}', b"", False
        ),
    )

    def handler(request, call_number):
        user_text = "\n".join(
            getattr(message, "content", "")
            for message in request.messages
            if type(message).__name__ == "UserMessage"
        )
        has_tool_result = any(isinstance(m, ToolMessage) for m in request.messages)
        if "Task title: Gated probe" in user_text and not has_tool_result:
            return CompletionResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="policy-gate-call",
                        name="httpx",
                        arguments={"targets": ["https://inscope.example.local"]},
                    )
                ],
                usage=Usage(prompt_tokens=5, completion_tokens=5, total_tokens=10),
                model="fake-tool-model",
                finish_reason="tool_calls",
            )
        return CompletionResponse(
            content='{"summary":"Completed without gated tool"}',
            usage=Usage(prompt_tokens=5, completion_tokens=5, total_tokens=10),
            model="fake-tool-model",
            finish_reason="stop",
        )

    provider = ScriptedToolProvider(handler)
    worker = _worker(provider)
    gated = _task(engagement, title="Gated probe")
    assert worker.run_once() >= 1
    assert worker.wait_for_idle(timeout=10)
    gated.refresh_from_db()
    assert gated.status == Task.Status.WAITING_FOR_APPROVAL
    # While the gated branch waits for a human, unrelated work still runs.
    unrelated = _task(engagement, title="Unrelated work")
    assert worker.run_once() >= 1
    assert worker.wait_for_idle(timeout=10)
    unrelated.refresh_from_db()
    assert unrelated.status == Task.Status.COMPLETED
    approval = ApprovalRequest.objects.get(
        engagement=engagement,
        action_type=ApprovalRequest.ActionType.TOOL_EXECUTION,
        task=gated,
    )
    assert approval.status == ApprovalRequest.Status.PENDING
    assert "httpx" in approval.targets or approval.tool_id == "httpx"
    assert approval.action["tool_id"] == "httpx"
    assert not ToolInvocation.objects.filter(task_id=gated.id).exists()
    # Pending policy gate did not stall the unrelated task or run.
    assert AgentRun.objects.filter(task=unrelated, status=AgentRun.Status.COMPLETED).exists()

    approval_services.decide_approval_request(
        approval_request=approval,
        actor=people["lead"],
        decision="APPROVED",
        rationale="Authorized this exact HTTP probe.",
    )
    assert worker.run_once() >= 1
    assert worker.wait_for_idle(timeout=10)
    gated.refresh_from_db()
    approval.refresh_from_db()
    assert gated.status == Task.Status.COMPLETED
    assert approval.status == ApprovalRequest.Status.APPROVED
    invocation = ToolInvocation.objects.get(task_id=gated.id)
    assert invocation.tool_id == "httpx"
    assert invocation.approval_request_id == approval.id
    assert invocation.status == ToolInvocation.Status.SUCCEEDED
    assert Event.objects.filter(
        engagement=engagement,
        event_type="approval.requested",
        task_id=gated.id,
        payload__action_type="TOOL_EXECUTION",
    ).exists()
