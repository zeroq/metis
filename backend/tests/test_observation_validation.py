"""Evidence-grounded recon observation validation coverage (#58)."""

from __future__ import annotations

import hashlib
import uuid

import pytest
from apps.agents import autonomy
from apps.agents import services as agent_services
from apps.agents.models import AgentMessage, AgentRun, OrchestrationDecision
from apps.engagements.models import Engagement, ScopeRule
from apps.events.models import Event
from apps.targets.models import Endpoint, Target
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from runtime.tools.recon_normalize import PARSER_VERSION, normalize_tool_output
from tests.observation_helpers import create_observation_event, create_tool_output

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    return {"lead": User.objects.create_user(username="lead", password="pw")}


def _engagement(people, slug="obs-validation"):
    engagement = Engagement.objects.create(
        slug=slug,
        name="Observation Validation Engagement",
        status=Engagement.Status.ACTIVE,
        allowed_tools=["httpx", "http.surface", "nmap", "tls.inspect", "dns.lookup"],
        created_by=people["lead"],
    )
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.URL_PREFIX,
        pattern="http://192.0.2.10:3000",
        added_by=people["lead"],
    )
    return engagement


def _task(engagement, title="Recon"):
    return Task.objects.create(
        engagement=engagement, title=title, assigned_agent="recon-agent"
    )


def _run(engagement, task, attempt=1):
    return AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="recon-agent",
        agent_version="1.0.0",
        status=AgentRun.Status.COMPLETED,
        attempt_number=attempt,
        correlation_id=uuid.uuid4(),
    )


def _http_observation(url, status=200, **extra):
    return {
        "record_type": "http",
        "url": url,
        "status_code": status,
        "method": "GET",
        "summary": f"HTTP {status} {url}",
        **extra,
    }


def _linked(observation, invocation, storage_ref):
    return {
        **observation,
        "evidence_refs": [storage_ref],
        "tool_invocation_ids": [str(invocation.id)],
    }


def test_fabricated_and_unreferenced_observations_are_rejected_without_mutation(
    people,
):
    engagement = _engagement(people)
    task = _task(engagement)
    run = _run(engagement, task)
    invocation, artifact, storage_ref, raw_bytes = create_tool_output(
        engagement=engagement,
        task=task,
        agent_run=run,
        observation=_http_observation("http://192.0.2.10:3000/real"),
        tool_id="httpx",
    )
    captured = _linked(
        _http_observation("http://192.0.2.10:3000/real"),
        invocation,
        storage_ref,
    )
    fabricated = _linked(
        _http_observation("http://192.0.2.10:3000/admin", status=200),
        invocation,
        storage_ref,
    )
    unreferenced = _http_observation("http://192.0.2.10:3000/real")
    schema_invalid = _linked(
        {
            "record_type": "port",
            "host": "192.0.2.10",
            "port": 99999,
            "protocol": "tcp",
            "state": "open",
            "summary": "Impossible port claim",
        },
        invocation,
        storage_ref,
    )
    body_smuggling = _linked(
        {
            **_http_observation("http://192.0.2.10:3000/real"),
            "body": "BIG-SECRET-BODY" * 1000,
        },
        invocation,
        storage_ref,
    )
    observations = [captured, fabricated, unreferenced, schema_invalid, body_smuggling]
    output = {"structured_output": {"observations": observations}}

    published = agent_services.publish_run_observations(run=run, output=output)
    assert len(published) == 1
    assert not AgentMessage.objects.filter(
        agent_run=run, message_type=AgentMessage.MessageType.OBSERVATION
    ).exclude(pk=published[0].pk).exists()

    decisions = list(
        OrchestrationDecision.objects.filter(
            engagement=engagement,
            action=OrchestrationDecision.Action.OBSERVATION_REJECTED,
        ).values_list("details__reason_code", "details__observation_index")
    )
    assert len(decisions) == 4
    assert {index: reason for reason, index in decisions} == {
        1: "unsupported_observation",
        2: "missing_evidence_reference",
        3: "schema_invalid",
        4: "unsupported_observation",
    }
    assert Event.objects.filter(
        engagement=engagement, event_type="observation.rejected"
    ).count() == 4
    rejection_text = " ".join(
        str(event.payload)
        for event in Event.objects.filter(
            engagement=engagement, event_type="observation.rejected"
        )
    )
    assert "BIG-SECRET-BODY" not in rejection_text

    # Only the verified observation materializes.
    result = autonomy.process_observation_events(engagement=engagement)
    assert result["processed"] == 1
    assert Target.objects.filter(engagement=engagement).count() == 1
    endpoints = list(Endpoint.objects.filter(engagement=engagement))
    assert [endpoint.url for endpoint in endpoints] == [
        "http://192.0.2.10:3000/real"
    ]

    # Original captured evidence remains intact and verifiable.
    from apps.evidence.storage import LocalEvidenceStorage

    assert (
        LocalEvidenceStorage().read_bytes(storage_ref, expected_sha256=artifact.sha256)
        == raw_bytes
    )


def test_observations_verify_against_their_own_tool_output_and_replay_idempotently(
    people,
):
    engagement = _engagement(people)
    task = _task(engagement)
    run = _run(engagement, task)
    inv_a, artifact_a, ref_a, _ = create_tool_output(
        engagement=engagement,
        task=task,
        agent_run=run,
        observation=_http_observation("http://192.0.2.10:3000/a", status=200),
        tool_id="httpx",
        tool_version="1.2.3",
        catalog_commit_hash="b" * 40,
    )
    inv_b, artifact_b, ref_b, _ = create_tool_output(
        engagement=engagement,
        task=task,
        agent_run=run,
        observation=_http_observation("http://192.0.2.10:3000/b", status=201),
        tool_id="httpx",
        tool_version="2.0.0",
        catalog_commit_hash="c" * 40,
    )
    obs_a = _linked(
        _http_observation("http://192.0.2.10:3000/a", status=200), inv_a, ref_a
    )
    obs_b = _linked(
        _http_observation("http://192.0.2.10:3000/b", status=201), inv_b, ref_b
    )
    cross_wired = _linked(
        _http_observation("http://192.0.2.10:3000/a", status=200), inv_b, ref_b
    )
    output = {"structured_output": {"observations": [obs_a, obs_b, cross_wired]}}

    published = agent_services.publish_run_observations(run=run, output=output)
    assert len(published) == 2
    by_invocation = {
        message.payload["tool_invocation_ids"][0]: message for message in published
    }
    assert str(inv_a.id) in by_invocation
    assert str(inv_b.id) in by_invocation
    message_a = by_invocation[str(inv_a.id)]
    message_b = by_invocation[str(inv_b.id)]
    assert message_a.payload["evidence_refs"] == [ref_a]
    assert message_b.payload["evidence_refs"] == [ref_b]
    prov_a = message_a.payload["provenance"]
    prov_b = message_b.payload["provenance"]
    assert prov_a["tool_id"] == "httpx"
    assert prov_a["tool_version"] == "1.2.3"
    assert prov_a["catalog_commit_hash"] == "b" * 40
    assert prov_a["invocation_id"] == str(inv_a.id)
    assert prov_a["parser_version"] == PARSER_VERSION
    assert prov_a["evidence_sha256"] == artifact_a.sha256
    assert prov_b["tool_version"] == "2.0.0"
    assert prov_b["catalog_commit_hash"] == "c" * 40
    assert prov_b["invocation_id"] == str(inv_b.id)
    assert prov_b["evidence_sha256"] == artifact_b.sha256
    assert OrchestrationDecision.objects.filter(
        engagement=engagement,
        action=OrchestrationDecision.Action.OBSERVATION_REJECTED,
        details__reason_code="unsupported_observation",
        details__observation_index=2,
    ).exists()

    # Replaying publication must not duplicate whiteboard messages/events.
    agent_services.publish_run_observations(run=run, output=output)
    assert AgentMessage.objects.filter(
        agent_run=run, message_type=AgentMessage.MessageType.OBSERVATION
    ).count() == 2
    assert Event.objects.filter(
        engagement=engagement, event_type="observation.created", agent_run_id=run.id
    ).count() == 2

    first = autonomy.process_observation_events(engagement=engagement)
    assert first["processed"] == 2
    assert Target.objects.filter(engagement=engagement).count() == 1
    endpoint_a = Endpoint.objects.get(engagement=engagement, path="/a")
    endpoint_b = Endpoint.objects.get(engagement=engagement, path="/b")
    for endpoint, invocation, artifact, ref in (
        (endpoint_a, inv_a, artifact_a, ref_a),
        (endpoint_b, inv_b, artifact_b, ref_b),
    ):
        observation_provenance = [
            entry["details"]["observation"]
            for entry in endpoint.provenance
            if isinstance(entry.get("details"), dict)
            and isinstance(entry["details"].get("observation"), dict)
        ]
        assert observation_provenance
        latest = observation_provenance[-1]
        assert latest["invocation_id"] == str(invocation.id)
        assert latest["evidence_sha256"] == artifact.sha256
        assert latest["parser_version"] == PARSER_VERSION
        assert latest["catalog_commit_hash"] == invocation.catalog_commit_hash
        assert latest["evidence_refs"] == [ref]
        assert latest["claim_type"] == "observed"
    assert ref_b not in str(endpoint_a.provenance)
    assert ref_a not in str(endpoint_b.provenance)

    # Replaying orchestration materialization is idempotent and keeps evidence.
    counts_before = (
        Target.objects.filter(engagement=engagement).count(),
        Endpoint.objects.filter(engagement=engagement).count(),
        Event.objects.filter(
            engagement=engagement, event_type="observation.created"
        ).count(),
    )
    second = autonomy.process_observation_events(engagement=engagement)
    assert second["processed"] == 0
    assert second["skipped"] >= 2
    assert counts_before == (
        Target.objects.filter(engagement=engagement).count(),
        Endpoint.objects.filter(engagement=engagement).count(),
        Event.objects.filter(
            engagement=engagement, event_type="observation.created"
        ).count(),
    )


def test_mcp_fetch_observations_verify_against_captured_output_and_evidence(
    people,
):
    engagement = _engagement(people)
    engagement.allowed_tools = [*engagement.allowed_tools, "mcp.fetch"]
    engagement.save(update_fields=["allowed_tools"])
    task = _task(engagement)
    run = _run(engagement, task)
    observation = {
        "record_type": "http",
        "url": "http://192.0.2.10:3000/rest/products/search?q=apple",
        "title": "Search products",
        "summary": "Fetched http://192.0.2.10:3000/rest/products/search?q=apple",
    }
    invocation, artifact, storage_ref, raw_bytes = create_tool_output(
        engagement=engagement,
        task=task,
        agent_run=run,
        observation=observation,
        tool_id="mcp.fetch",
        tool_version="1.2.0",
    )
    assert b"Contents of http://192.0.2.10:3000/rest/products/search?q=apple:" in raw_bytes
    linked = _linked(observation, invocation, storage_ref)

    # A claim not present in the fetched page title is rejected.
    fabricated = _linked(
        {
            **observation,
            "url": "http://192.0.2.10:3000/rest/admin",
            "title": "Admin",
        },
        invocation,
        storage_ref,
    )
    published = agent_services.publish_run_observations(
        run=run,
        output={"structured_output": {"observations": [linked, fabricated]}},
    )
    assert len(published) == 1
    payload = published[0].payload
    assert payload["url"] == observation["url"]
    assert payload["provenance"]["tool_id"] == "mcp.fetch"
    assert payload["provenance"]["invocation_id"] == str(invocation.id)
    assert payload["provenance"]["evidence_sha256"] == artifact.sha256
    assert payload["provenance"]["parser_version"] == PARSER_VERSION
    assert OrchestrationDecision.objects.filter(
        engagement=engagement,
        action=OrchestrationDecision.Action.OBSERVATION_REJECTED,
        details__reason_code="unsupported_observation",
    ).exists()

    # Re-parsing the captured stdout verifies the evidence-backed observation.
    from apps.agents.observation_validation import verify_observation_claim

    verified = verify_observation_claim(
        engagement=engagement,
        observation=payload,
        run=run,
    )
    assert verified["ok"] is True
    assert verified["materializable"] is True
    assert verified["verification"]["tool_id"] == "mcp.fetch"

    # Tampering with captured bytes breaks re-verification.
    from apps.evidence.storage import LocalEvidenceStorage

    storage = LocalEvidenceStorage()
    storage._resolve_ref(storage_ref).write_bytes(b"Contents of http://192.0.2.10:3000/other:\n# Other")
    tampered = verify_observation_claim(
        engagement=engagement,
        observation=payload,
        run=run,
    )
    assert tampered["ok"] is False
    assert tampered["reason_code"] == "evidence_integrity_failed"


def test_direct_observation_event_enforces_run_association(people):
    engagement = _engagement(people)
    task = _task(engagement)
    run_a = _run(engagement, task, attempt=1)
    run_b = _run(engagement, task, attempt=2)
    invocation_b, _, ref_b, _ = create_tool_output(
        engagement=engagement,
        task=task,
        agent_run=run_b,
        observation=_http_observation("http://192.0.2.10:3000/from-b"),
        tool_id="httpx",
    )
    observation_b = _linked(
        _http_observation("http://192.0.2.10:3000/from-b"), invocation_b, ref_b
    )

    # Event claims run A, but its observation references run B's captured output.
    cross_run_event = Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        task_id=task.id,
        agent_run_id=run_a.id,
        payload={
            "kind": "observation",
            "summary": observation_b["summary"],
            "agent_id": "recon-agent",
            "task_id": str(task.id),
            "agent_run_id": str(run_a.id),
            "evidence_refs": [ref_b],
            "tool_invocation_ids": [str(invocation_b.id)],
            "observation": {
                **observation_b,
                "agent_run_id": str(run_a.id),
            },
        },
    )
    # A forged payload run id cannot override the durable event run id.
    forged_event = Event.objects.create(
        engagement=engagement,
        event_type="observation.created",
        task_id=task.id,
        agent_run_id=run_a.id,
        payload={
            "kind": "observation",
            "summary": "Forged run association",
            "agent_id": "recon-agent",
            "task_id": str(task.id),
            "agent_run_id": str(run_b.id),
            "evidence_refs": [ref_b],
            "tool_invocation_ids": [str(invocation_b.id)],
            "observation": {
                **_linked(
                    _http_observation("http://192.0.2.10:3000/from-b"),
                    invocation_b,
                    ref_b,
                ),
                "agent_run_id": str(run_b.id),
            },
        },
    )

    result = autonomy.process_observation_events(engagement=engagement)
    assert result["processed"] == 2
    assert result["target_ids"] == []
    assert result["endpoint_ids"] == []
    assert Target.objects.filter(engagement=engagement).count() == 0
    assert Endpoint.objects.filter(engagement=engagement).count() == 0
    rejected = {
        decision.source_event_id: decision.details["reason_code"]
        for decision in OrchestrationDecision.objects.filter(
            engagement=engagement,
            action=OrchestrationDecision.Action.OBSERVATION_REJECTED,
        )
    }
    assert rejected[cross_run_event.id] in {
        "unrelated_tool_invocation",
        "agent_run_mismatch",
    }
    assert rejected[forged_event.id] == "agent_run_mismatch"
    assert Event.objects.filter(
        engagement=engagement, event_type="observation.rejected"
    ).count() == 2


def test_parser_errors_are_preserved_as_limitations_without_materializing(
    people,
):
    engagement = _engagement(people)
    task = _task(engagement)
    run = _run(engagement, task)
    inv_http, _, ref_http, _ = create_tool_output(
        engagement=engagement,
        task=task,
        agent_run=run,
        observation={},
        raw_output=b'{"url": "http://192.0.2.10:3000/broken", ',
        tool_id="httpx",
    )
    inv_nmap, _, ref_nmap, _ = create_tool_output(
        engagement=engagement,
        task=task,
        agent_run=run,
        observation={},
        raw_output=b"<nmaprun><host><ports><port portid='80'>",
        tool_id="nmap",
        exit_code=2,
    )
    published = []
    for invocation, storage_ref, raw, tool_id, exit_code, truncated in (
        (inv_http, ref_http, b'{"url": "http://192.0.2.10:3000/broken", ', "httpx", 0, False),
        (
            inv_nmap,
            ref_nmap,
            b"<nmaprun><host><ports><port portid='80'>",
            "nmap",
            2,
            True,
        ),
    ):
        normalized = normalize_tool_output(
            tool_id=tool_id,
            stdout=raw.decode("utf-8"),
            stderr="bedrock parser failure" if exit_code else "",
            exit_code=exit_code,
            truncated=truncated,
            targets=["http://192.0.2.10:3000/broken"],
            invocation_id=str(invocation.id),
            tool_version=invocation.tool_version or "1.0.0",
            catalog_commit_hash=invocation.catalog_commit_hash or "",
        )
        assert normalized["parse_status"] in ("error", "empty")
        assert normalized["observation_records"] == []
        published.extend(
            agent_services.publish_tool_observations(
                run=run,
                normalized=normalized,
                evidence_refs=[storage_ref],
            )
        )

    assert len(published) == 2
    for message in published:
        payload = message.payload
        assert payload["observation_type"] == "limitation_error"
        assert payload["claim_type"] == "limitation"
        assert payload["provenance"]["parser_version"] == PARSER_VERSION
        assert payload["provenance"]["invocation_id"]
        assert payload["evidence_refs"] in ([ref_http], [ref_nmap])
        assert payload["summary"]

    result = autonomy.process_observation_events(engagement=engagement)
    assert result["processed"] == 2
    assert result["rejected"] == []
    assert result["target_ids"] == []
    assert result["endpoint_ids"] == []
    assert Target.objects.filter(engagement=engagement).count() == 0
    assert Endpoint.objects.filter(engagement=engagement).count() == 0
    assert OrchestrationDecision.objects.filter(
        engagement=engagement,
        action=OrchestrationDecision.Action.SKIPPED,
        details__reason_code="non_materializable_claim",
    ).count() == 2
    # Limitation observations remain linked to their raw evidence artifact.
    assert Event.objects.filter(
        engagement=engagement, event_type="observation.created"
    ).count() == 2


def test_tampered_evidence_is_rejected_and_not_materialized(people):
    engagement = _engagement(people)
    task = _task(engagement)
    event = create_observation_event(
        engagement=engagement,
        task=task,
        observation=_http_observation("http://192.0.2.10:3000/tampered"),
    )
    from apps.evidence.storage import LocalEvidenceStorage

    storage = LocalEvidenceStorage()
    assert (
        storage.read_bytes(
            event.evidence_ref, expected_sha256=event.artifact.sha256
        )
        == event.raw_output
    )
    # Tamper with the stored raw bytes after capture.
    tampered_path = storage._resolve_ref(event.evidence_ref)
    tampered_path.write_bytes(b"tampered evidence")

    result = autonomy.process_observation_events(engagement=engagement)
    assert result["processed"] == 1
    assert result["target_ids"] == []
    assert result["endpoint_ids"] == []
    assert Target.objects.filter(engagement=engagement).count() == 0
    assert Endpoint.objects.filter(engagement=engagement).count() == 0
    decision = OrchestrationDecision.objects.get(
        engagement=engagement,
        action=OrchestrationDecision.Action.OBSERVATION_REJECTED,
        source_event_id=event.id,
    )
    assert decision.details["reason_code"] == "evidence_integrity_failed"
    assert Event.objects.filter(
        engagement=engagement, event_type="observation.rejected"
    ).count() == 1
    event.artifact.refresh_from_db()
    assert event.artifact.storage_ref == event.evidence_ref
    assert event.artifact.sha256 == hashlib.sha256(event.raw_output).hexdigest()


def test_untrusted_observation_content_is_sanitized_before_structured_storage(
    people,
):
    engagement = _engagement(people)
    task = _task(engagement)
    run = _run(engagement, task)
    title = "Dashboard password=hunter2 <script>alert(1)</script>"
    observation = _http_observation(
        "http://192.0.2.10:3000/dashboard", status=200, title=title
    )
    invocation, artifact, storage_ref, _ = create_tool_output(
        engagement=engagement,
        task=task,
        agent_run=run,
        observation=observation,
        tool_id="httpx",
    )
    published = agent_services.publish_run_observations(
        run=run,
        output={
            "structured_output": {
                "observations": [
                    _linked(observation, invocation, storage_ref),
                ]
            }
        },
    )
    assert len(published) == 1
    message = published[0]
    assert "hunter2" not in str(message.payload)
    assert "[REDACTED]" in message.payload["title"]
    assert "hunter2" not in str(
        Event.objects.get(
            engagement=engagement, event_type="observation.created"
        ).payload
    )

    autonomy.process_observation_events(engagement=engagement)
    endpoint = Endpoint.objects.get(engagement=engagement, path="/dashboard")
    assert "hunter2" not in str(endpoint.metadata)
    assert "hunter2" not in str(endpoint.provenance)
    assert endpoint.metadata["title"] == message.payload["title"]
    assert (
        endpoint.provenance[-1]["details"]["observation"]["evidence_sha256"]
        == artifact.sha256
    )

def test_model_inference_is_preserved_but_never_materialized(people):
    engagement = _engagement(people)
    task = _task(engagement)
    run = _run(engagement, task)
    inferred = {
        "summary": "An admin interface probably exists on this host.",
        "url": "http://192.0.2.10:3000/likely-admin",
        "claim_type": "inferred",
        "observation_type": "http_endpoint",
        "status_code": 200,
        "evidence_refs": [],
    }
    published = agent_services.publish_run_observations(
        run=run,
        output={"structured_output": {"observations": [inferred]}},
    )
    assert len(published) == 1
    message = published[0]
    assert message.payload["claim_type"] == "inferred"
    assert message.payload["observation_type"] == "http_endpoint"
    assert message.payload["provenance"]["source"] == "model_observation"

    result = autonomy.process_observation_events(engagement=engagement)
    assert result["processed"] == 1
    assert result["rejected"] == []
    assert result["target_ids"] == []
    assert result["endpoint_ids"] == []
    assert Target.objects.filter(engagement=engagement).count() == 0
    assert Endpoint.objects.filter(engagement=engagement).count() == 0
    assert OrchestrationDecision.objects.filter(
        engagement=engagement,
        action=OrchestrationDecision.Action.SKIPPED,
        details__claim_type="inferred",
        details__reason_code="non_materializable_claim",
    ).exists()
