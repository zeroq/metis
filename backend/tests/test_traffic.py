import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from apps.approvals import services as approval_services
from apps.engagements.models import Engagement, EngagementAuditEvent, EngagementMembership
from apps.events.models import Event
from apps.evidence import services as evidence_services
from apps.evidence.models import EvidenceArtifact
from apps.evidence.storage import LocalEvidenceStorage
from apps.executions.models import ToolInvocation
from apps.findings import services as finding_services
from apps.findings.models import Finding
from apps.traffic import services as traffic_services
from apps.traffic.models import TrafficExchange, TrafficFindingBinding
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    return {
        name: User.objects.create_user(username=name, password="pw")
        for name in ("lead", "operator", "reviewer", "observer", "outsider")
    }


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="traffic-eng",
        name="Traffic Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )
    for name, role in (
        ("operator", "OPERATOR"),
        ("reviewer", "REVIEWER"),
        ("observer", "OBSERVER"),
    ):
        EngagementMembership.objects.create(
            engagement=eng, user=people[name], role=role
        )
    return eng


def _capture(engagement, **overrides):
    payload = {
        "engagement": engagement,
        "method": "POST",
        "url": "https://app.traffic.local/login?token=query-secret&next=/home",
        "request_headers": {
            "Authorization": "Bearer super-secret-token",
            "Cookie": "session=abc123",
            "Content-Type": "application/json; charset=utf-8",
            "X-Trace": "trace-123",
        },
        "request_body": json.dumps({"user": "alice", "password": "hunter2"}),
        "status_code": 200,
        "reason_phrase": "OK",
        "response_headers": {
            "Content-Type": "application/json",
            "Set-Cookie": "sid=response-secret; HttpOnly",
        },
        "response_body": json.dumps({"ok": True, "token": "response-secret"}),
        "duration_ms": 42,
        "source": TrafficExchange.Source.TOOL,
        "tool_id": "mcp.fetch",
        "tool_version": "1.2.0",
        "metadata": {"scenario": "login"},
    }
    payload.update(overrides)
    return traffic_services.capture_exchange(**payload)


def test_capture_exchange_sanitizes_metadata_and_stores_body_evidence(
    engagement, people, metis_repos
):
    exchange = _capture(engagement)

    assert exchange.host == "app.traffic.local"
    assert exchange.path == "/login"
    assert exchange.status_code == 200
    assert exchange.duration_ms == 42
    assert exchange.request_headers["Authorization"] == "[REDACTED]"
    assert exchange.request_headers["Cookie"] == "[REDACTED]"
    assert exchange.response_headers["Set-Cookie"] == "[REDACTED]"
    assert "query-secret" not in exchange.url
    assert "[REDACTED" in exchange.url
    assert exchange.request_headers["X-Trace"] == "trace-123"
    assert exchange.response_headers["Content-Type"] == "application/json"

    request_artifact = exchange.request_evidence
    response_artifact = exchange.response_evidence
    assert request_artifact is not None and response_artifact is not None
    assert request_artifact.artifact_type == EvidenceArtifact.ArtifactType.HTTP_REQUEST
    assert response_artifact.artifact_type == EvidenceArtifact.ArtifactType.HTTP_RESPONSE
    assert request_artifact.provenance["traffic_exchange_id"] == str(exchange.id)
    assert response_artifact.provenance["direction"] == "response"
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    request_bytes = storage.read_bytes(request_artifact.storage_ref)
    response_bytes = storage.read_bytes(response_artifact.storage_ref)
    assert b"alice" in request_bytes
    assert b"response-secret" in response_bytes
    assert request_artifact.sha256 == hashlib.sha256(request_bytes).hexdigest()
    # Captured bodies inherit evidence policy scanning and safe-export rules.
    assert request_artifact.requires_review is True
    safe, reason = evidence_services.artifact_export_safe(request_artifact)
    assert safe is False
    assert reason

    audit = EngagementAuditEvent.objects.get(
        engagement=engagement,
        action=EngagementAuditEvent.Action.TRAFFIC_CAPTURED,
        target_id=str(exchange.id),
    )
    assert "super-secret-token" not in json.dumps(audit.details)
    assert "query-secret" not in json.dumps(audit.details)
    event = Event.objects.get(engagement=engagement, event_type="traffic.captured")
    assert event.payload["exchange_id"] == str(exchange.id)
    assert "hunter2" not in json.dumps(event.payload)


def test_capture_exchange_truncates_large_bodies_and_rejects_invalid_input(
    engagement, settings, metis_repos
):
    settings.METIS_TRAFFIC_MAX_BODY_BYTES = 1024
    exchange = _capture(
        engagement,
        request_body=b"a" * 2048,
        response_body=b"b" * 2048,
    )
    assert exchange.request_size == 2048
    assert exchange.response_size == 2048
    assert exchange.metadata["request_body_truncated"] is True
    assert exchange.metadata["response_body_truncated"] is True
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    assert len(storage.read_bytes(exchange.request_evidence.storage_ref)) == 1024
    assert len(storage.read_bytes(exchange.response_evidence.storage_ref)) == 1024

    for kwargs in (
        {"method": "BAD METHOD"},
        {"url": "ftp://example.com/file"},
        {"url": "http://"},
        {"status_code": 999},
        {"source": "NOPE"},
    ):
        with pytest.raises(ValidationError):
            _capture(engagement, **kwargs)


def test_traffic_api_search_bind_unbind_and_permissions(engagement, people):
    exchange = _capture(engagement)
    second = _capture(
        engagement,
        method="GET",
        url="https://api.traffic.local/users?id=1",
        request_body="",
        status_code=403,
        response_headers={"Content-Type": "application/json"},
        response_body='{"detail":"forbidden"}',
    )
    finding = finding_services.create_finding(
        engagement=engagement,
        actor=people["lead"],
        data={"title": "Broken access control", "severity": "HIGH"},
    )
    other_engagement = Engagement.objects.create(
        slug="other-traffic-eng",
        name="Other",
        created_by=people["lead"],
    )
    other_finding = finding_services.create_finding(
        engagement=other_engagement,
        actor=people["lead"],
        data={"title": "Other finding"},
    )

    client = APIClient()
    client.force_authenticate(user=people["observer"])
    listed = client.get("/api/engagements/traffic-eng/traffic/")
    assert listed.status_code == 200
    assert listed.data["count"] == 2
    filtered = client.get(
        "/api/engagements/traffic-eng/traffic/", {"method": "post", "status_code": "200"}
    )
    assert filtered.status_code == 200
    assert filtered.data["count"] == 1
    assert filtered.data["results"][0]["id"] == str(exchange.id)
    searched = client.get(
        "/api/engagements/traffic-eng/traffic/", {"search": "users"}
    )
    assert searched.data["count"] == 1
    assert searched.data["results"][0]["id"] == str(second.id)

    detail = client.get(f"/api/engagements/traffic-eng/traffic/{exchange.id}/")
    assert detail.status_code == 200
    assert detail.data["request_evidence"] == str(exchange.request_evidence_id)
    assert detail.data["request_headers"]["Authorization"] == "[REDACTED]"

    # Observers can read but cannot bind.
    denied = client.post(
        f"/api/engagements/traffic-eng/traffic/{exchange.id}/bind/",
        {"finding_id": str(finding.id)},
        format="json",
    )
    assert denied.status_code == 403

    client.force_authenticate(user=people["operator"])
    bound = client.post(
        f"/api/engagements/traffic-eng/traffic/{exchange.id}/bind/",
        {"finding_id": str(finding.id), "role": "PRIMARY", "note": "Exact login proof."},
        format="json",
    )
    assert bound.status_code == 200, bound.data
    assert bound.data["role"] == "PRIMARY"
    assert bound.data["finding"] == str(finding.id)
    assert bound.data["bound_by"] == "operator"
    assert TrafficFindingBinding.objects.filter(exchange=exchange, finding=finding).exists()

    # Idempotent update of existing binding.
    updated = client.post(
        f"/api/engagements/traffic-eng/traffic/{exchange.id}/bind/",
        {"finding_id": str(finding.id), "role": "VALIDATION", "note": "Reproduced."},
        format="json",
    )
    assert updated.status_code == 200
    assert TrafficFindingBinding.objects.filter(exchange=exchange, finding=finding).count() == 1
    assert updated.data["role"] == "VALIDATION"

    # Cross-engagement and hidden-engagement bindings are rejected.
    cross = client.post(
        f"/api/engagements/traffic-eng/traffic/{exchange.id}/bind/",
        {"finding_id": str(other_finding.id)},
        format="json",
    )
    assert cross.status_code == 404
    client.force_authenticate(user=people["outsider"])
    assert client.get("/api/engagements/traffic-eng/traffic/").status_code == 404
    assert (
        client.get(f"/api/engagements/traffic-eng/traffic/{exchange.id}/").status_code
        == 404
    )

    client.force_authenticate(user=people["operator"])
    unbound = client.post(
        f"/api/engagements/traffic-eng/traffic/{exchange.id}/unbind/",
        {"finding_id": str(finding.id)},
        format="json",
    )
    assert unbound.status_code == 204
    assert not TrafficFindingBinding.objects.filter(
        exchange=exchange, finding=finding
    ).exists()
    missing = client.post(
        f"/api/engagements/traffic-eng/traffic/{exchange.id}/unbind/",
        {"finding_id": str(finding.id)},
        format="json",
    )
    assert missing.status_code == 404


def test_bound_traffic_evidence_allows_finding_confirmation(engagement, people):
    exchange = _capture(engagement)
    finding = finding_services.create_finding(
        engagement=engagement,
        actor=people["lead"],
        data={"title": "Exposed token", "severity": "HIGH"},
    )
    finding_services.transition_finding(
        finding=finding,
        actor=people["lead"],
        to_status=Finding.Status.VALIDATING,
        rationale="Begin validation.",
    )
    with pytest.raises(Exception) as excinfo:
        finding_services.transition_finding(
            finding=finding,
            actor=people["reviewer"],
            to_status=Finding.Status.CONFIRMED,
            rationale="No evidence yet.",
        )
    assert "linked validation evidence" in str(excinfo.value)

    traffic_services.bind_finding(
        exchange=exchange,
        finding=finding,
        actor=people["reviewer"],
        role=TrafficFindingBinding.Role.VALIDATION,
        note="Bound exchange proves token exposure.",
    )
    with pytest.raises(Exception) as pending_review:
        finding_services.transition_finding(
            finding=finding,
            actor=people["reviewer"],
            to_status=Finding.Status.CONFIRMED,
            rationale="Bound exchange is flagged for sensitive-data review.",
        )
    assert "sensitive-data review" in str(pending_review.value)

    for artifact in (exchange.request_evidence, exchange.response_evidence):
        evidence_services.review_artifact_findings(
            artifact=artifact,
            actor=people["reviewer"],
            decision="ACKNOWLEDGED",
            rationale="Reviewed synthetic traffic fixture.",
        )

    confirmed = finding_services.transition_finding(
        finding=finding,
        actor=people["reviewer"],
        to_status=Finding.Status.CONFIRMED,
        rationale="Confirmed from reviewed bound traffic exchange.",
    )
    assert confirmed.status == Finding.Status.CONFIRMED


class _EchoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        response = b"echo:" + body
        self.send_response(201, "Created")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Set-Cookie", "sid=response-secret")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


@pytest.mark.django_db(transaction=True)
def test_recording_proxy_captures_http_exchange(engagement, metis_repos, monkeypatch):
    from runtime.tools import traffic_proxy
    from runtime.tools.traffic_proxy import RecordingProxyServer

    class _AllowingPolicy:
        def __init__(self, engagement):
            self.engagement = engagement

        def validate_or_raise(self, url, stage="proxy"):
            return None

    monkeypatch.setattr(traffic_proxy, "EgressPolicy", _AllowingPolicy)
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    upstream_port = upstream.server_address[1]

    try:
        with RecordingProxyServer(engagement) as proxy:
            import http.client

            connection = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5)
            connection.request(
                "POST",
                f"http://127.0.0.1:{upstream_port}/echo?token=query-secret",
                body=b"hello-body",
                headers={
                    "Authorization": "Bearer proxy-secret",
                    "Content-Type": "text/plain",
                },
            )
            response = connection.getresponse()
            assert response.status == 201
            assert response.read() == b"echo:hello-body"
            connection.close()

            deadline = time.time() + 3
            exchange = None
            while time.time() < deadline:
                exchange = TrafficExchange.objects.filter(
                    engagement=engagement, path="/echo"
                ).first()
                if exchange is not None:
                    break
                time.sleep(0.05)
            assert exchange is not None
            assert exchange.method == "POST"
            assert exchange.host == "127.0.0.1"
            assert exchange.status_code == 201
            assert exchange.source == TrafficExchange.Source.PROXY
            assert exchange.request_headers["Authorization"] == "[REDACTED]"
            assert "query-secret" not in exchange.url
            assert exchange.request_evidence_id is not None
            assert exchange.response_evidence_id is not None
            storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
            assert storage.read_bytes(exchange.request_evidence.storage_ref) == b"hello-body"
            assert storage.read_bytes(exchange.response_evidence.storage_ref) == b"echo:hello-body"
    finally:
        upstream.shutdown()
        upstream.server_close()


def test_recording_proxy_blocks_out_of_scope_requests(engagement):
    import http.client

    from runtime.tools.traffic_proxy import RecordingProxyServer

    with RecordingProxyServer(engagement) as proxy:
        connection = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5)
        connection.request("GET", "http://127.0.0.1:9/blocked")
        response = connection.getresponse()
        assert response.status == 403
        assert response.read()
        connection.close()
    assert TrafficExchange.objects.filter(engagement=engagement).count() == 0


class _ReplayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format, *args):
        return

    def _reply(self, status, body, headers=None):
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/redirect-out"):
            self._reply(302, b"", {"Location": "https://outside.example.test/secret"})
            return
        if self.path.startswith("/redirect"):
            self._reply(302, b"", {"Location": "/final"})
            return
        if self.path.startswith("/final"):
            self._reply(
                200,
                b"final-body",
                {"Content-Type": "text/plain", "X-Replay": "ok"},
            )
            return
        self._reply(404, b"not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        self._reply(
            201,
            b"echo:" + body,
            {"Content-Type": "text/plain", "Set-Cookie": "sid=replay-secret"},
        )


class _AllowLocalPolicy:
    """Deterministic local-fixture policy that allows only loopback replay."""

    def __init__(self, engagement, *, audit=None):
        self.engagement = engagement
        self.audit = audit

    def validate_or_raise(self, url, *, stage="preflight", hop=None):
        from urllib.parse import urlsplit

        from runtime.tools.network_policy import EgressBlocked, EgressDecision

        host = (urlsplit(url).hostname or "").lower()
        if host not in ("127.0.0.1", "localhost"):
            decision = EgressDecision(
                allowed=False,
                stage=stage,
                attempted_host=host,
                reason="Out of scope for local replay fixture.",
                redirect_hop=hop,
            )
            if self.audit is not None:
                self.audit.record(decision)
            if stage == "redirect":
                raise EgressBlocked(
                    f"Redirect blocked at hop {hop} for host '{host}'.", decision=decision
                )
            raise EgressBlocked(
                f"Scope check failed for target host '{host}'.", decision=decision
            )
        decision = EgressDecision(
            allowed=True,
            stage=stage,
            attempted_host=host,
            attempted_ip="127.0.0.1",
            resolved_addresses=("127.0.0.1",),
            redirect_hop=hop,
        )
        if self.audit is not None:
            self.audit.record(decision)
        return decision


@pytest.fixture
def local_replay_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ReplayHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.django_db(transaction=True)
def test_replay_redacts_captures_redirects_and_audits(
    engagement, people, metis_repos, local_replay_server, monkeypatch
):
    from runtime.tools import traffic_replay

    monkeypatch.setattr(traffic_replay, "EgressPolicy", _AllowLocalPolicy)
    source = _capture(
        engagement,
        method="POST",
        url=f"{local_replay_server}/echo?token=original-secret",
        request_headers={
            "Authorization": "Bearer original-secret",
            "Content-Type": "text/plain",
        },
        request_body=b"replay-body",
        status_code=200,
        response_body=b"previous",
    )

    # State-changing replay is approval-gated by default.
    with pytest.raises(Exception) as excinfo:
        traffic_replay.replay_exchange(exchange=source, actor=people["operator"])
    assert "approval" in str(excinfo.value).lower()
    blocked_invocation = ToolInvocation.objects.get(tool_id="traffic.replay")
    assert blocked_invocation.status == ToolInvocation.Status.BLOCKED
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.TRAFFIC_REPLAY_BLOCKED,
        target_id=str(source.id),
    ).exists()
    assert TrafficExchange.objects.filter(engagement=engagement).count() == 1

    approval = approval_services.create_approval_request(
        engagement=engagement,
        actor=people["lead"],
        data={
            "action_type": "TOOL_EXECUTION",
            "tool_id": "traffic.replay",
            "targets": [source.url],
            "args": [str(source.id)],
            "rationale": "Replay captured login exchange for validation.",
        },
    )
    approval_services.decide_approval_request(
        approval_request=approval,
        actor=people["lead"],
        decision="APPROVED",
        rationale="Authorized replay.",
    )
    result = traffic_replay.replay_exchange(
        exchange=source,
        actor=people["operator"],
        approval_request_id=str(approval.id),
        header_overrides={"Authorization": "Bearer override-secret"},
    )
    assert result.status_code == 201
    assert result.response_body == b"echo:replay-body"
    assert result.response_headers["Set-Cookie"] == "[REDACTED]"
    replay_exchange = result.exchange
    assert replay_exchange.source == TrafficExchange.Source.REPLAY
    assert replay_exchange.method == "POST"
    assert replay_exchange.status_code == 201
    assert replay_exchange.metadata["replayed_from_exchange_id"] == str(source.id)
    assert replay_exchange.request_headers["Authorization"] == "[REDACTED]"
    assert "override-secret" not in json.dumps(replay_exchange.request_headers)
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    assert storage.read_bytes(replay_exchange.response_evidence.storage_ref) == b"echo:replay-body"
    result.invocation.refresh_from_db()
    assert result.invocation.status == ToolInvocation.Status.SUCCEEDED
    assert result.invocation.approval_request_id == approval.id
    assert result.invocation.arguments["replay_exchange_id"] == str(replay_exchange.id)
    audit = EngagementAuditEvent.objects.get(
        engagement=engagement,
        action=EngagementAuditEvent.Action.TRAFFIC_REPLAYED,
        target_id=str(source.id),
    )
    assert audit.details["replay_exchange_id"] == str(replay_exchange.id)
    assert "override-secret" not in json.dumps(audit.details)

    # GET redirects are revalidated hop-by-hop and recorded.
    redirect_source = _capture(
        engagement,
        method="GET",
        url=f"{local_replay_server}/redirect",
        request_body=b"",
        status_code=200,
        response_body=b"previous",
    )
    redirected = traffic_replay.replay_exchange(
        exchange=redirect_source, actor=people["observer"]
    )
    assert redirected.status_code == 200
    assert redirected.response_body == b"final-body"
    assert len(redirected.redirect_chain) == 1
    assert redirected.exchange.url.endswith("/final")
    assert redirected.exchange.metadata["requested_url"].endswith("/redirect")
    assert redirected.exchange.metadata["replayed_from_exchange_id"] == str(redirect_source.id)


@pytest.mark.django_db(transaction=True)
def test_replay_out_of_scope_is_blocked_and_audited(engagement, people):
    from runtime.tools.exceptions import ToolPolicyViolation
    from runtime.tools.traffic_replay import replay_exchange

    source = _capture(
        engagement,
        method="GET",
        url="https://outside.example.test/private",
        request_body=b"",
        status_code=200,
        response_body=b"previous",
    )
    with pytest.raises(ToolPolicyViolation) as excinfo:
        replay_exchange(exchange=source, actor=people["operator"])
    assert "scope" in str(excinfo.value).lower()
    invocation = ToolInvocation.objects.get(tool_id="traffic.replay")
    assert invocation.status == ToolInvocation.Status.BLOCKED
    assert invocation.egress_audit["decisions"]
    assert invocation.egress_audit["decisions"][-1]["allowed"] is False
    assert TrafficExchange.objects.filter(engagement=engagement).count() == 1
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.TRAFFIC_REPLAY_BLOCKED,
        target_id=str(source.id),
    ).exists()


@pytest.mark.django_db(transaction=True)
def test_replay_enforces_throttling_and_stops(
    engagement, people, local_replay_server, monkeypatch
):
    from runtime.tools import traffic_replay
    from runtime.tools.exceptions import ToolPolicyViolation

    monkeypatch.setattr(traffic_replay, "EgressPolicy", _AllowLocalPolicy)
    source = _capture(
        engagement,
        method="GET",
        url=f"{local_replay_server}/final",
        request_body=b"",
        status_code=200,
        response_body=b"previous",
    )
    engagement.execution_policy = {
        **engagement.execution_policy,
        "min_target_interval_ms": 60_000,
    }
    engagement.save(update_fields=["execution_policy"])
    traffic_replay.replay_exchange(exchange=source, actor=people["operator"])
    with pytest.raises(ToolPolicyViolation) as excinfo:
        traffic_replay.replay_exchange(exchange=source, actor=people["operator"])
    assert "minimum interval not met" in str(excinfo.value)

    engagement.execution_stopped_at = timezone.now()
    engagement.execution_stop_reason = "Maintenance window"
    engagement.save(update_fields=["execution_stopped_at", "execution_stop_reason"])
    with pytest.raises(ToolPolicyViolation) as excinfo:
        traffic_replay.replay_exchange(exchange=source, actor=people["operator"])
    assert "stopped" in str(excinfo.value).lower()


@pytest.mark.django_db(transaction=True)
def test_replay_refuses_purged_truncated_or_modified_request_evidence(
    engagement, people, metis_repos, settings, local_replay_server, monkeypatch
):
    from runtime.tools import traffic_replay
    from runtime.tools.exceptions import ToolExecutionError

    monkeypatch.setattr(traffic_replay, "EgressPolicy", _AllowLocalPolicy)
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    purged = _capture(
        engagement,
        method="GET",
        url=f"{local_replay_server}/final",
        request_body=b"original-request",
        status_code=200,
        response_body=b"previous",
        storage=storage,
    )
    purged.request_evidence.purged_at = timezone.now()
    purged.request_evidence.save(update_fields=["purged_at"])
    with pytest.raises(ToolExecutionError, match="purged"):
        traffic_replay.replay_exchange(exchange=purged, actor=people["operator"])
    assert TrafficExchange.objects.filter(engagement=engagement).count() == 1

    settings.METIS_TRAFFIC_MAX_BODY_BYTES = 1024
    truncated = _capture(
        engagement,
        method="GET",
        url=f"{local_replay_server}/final",
        request_body=b"x" * 2048,
        status_code=200,
        response_body=b"previous",
        storage=storage,
    )
    assert truncated.metadata["request_body_truncated"] is True
    with pytest.raises(ToolExecutionError, match="truncated"):
        traffic_replay.replay_exchange(exchange=truncated, actor=people["operator"])
    settings.METIS_TRAFFIC_MAX_BODY_BYTES = 1_048_576

    tampered = _capture(
        engagement,
        method="GET",
        url=f"{local_replay_server}/final",
        request_body=b"original-request",
        status_code=200,
        response_body=b"previous",
        storage=storage,
    )
    tampered_path = storage.base_dir / tampered.request_evidence.storage_ref
    tampered_path.write_bytes(b"tampered-request")
    with pytest.raises(ToolExecutionError, match="SHA-256|mismatch"):
        traffic_replay.replay_exchange(exchange=tampered, actor=people["operator"])
    assert TrafficExchange.objects.filter(engagement=engagement).count() == 3


@pytest.mark.django_db(transaction=True)
def test_replay_rejects_mismatched_approval_and_out_of_scope_redirect(
    engagement, people, local_replay_server, monkeypatch
):
    from runtime.tools import traffic_replay
    from runtime.tools.exceptions import ToolPolicyViolation

    monkeypatch.setattr(traffic_replay, "EgressPolicy", _AllowLocalPolicy)
    source = _capture(
        engagement,
        method="POST",
        url=f"{local_replay_server}/echo",
        request_headers={"Content-Type": "text/plain"},
        request_body=b"data",
        status_code=200,
        response_body=b"previous",
    )
    wrong_approval = approval_services.create_approval_request(
        engagement=engagement,
        actor=people["lead"],
        data={
            "action_type": "TOOL_EXECUTION",
            "tool_id": "traffic.replay",
            "targets": [source.url],
            "args": ["different-exchange-id"],
            "rationale": "Approval for another exchange.",
        },
    )
    approval_services.decide_approval_request(
        approval_request=wrong_approval,
        actor=people["lead"],
        decision="APPROVED",
        rationale="Approved.",
    )
    with pytest.raises(ToolPolicyViolation, match="bound to a different action"):
        traffic_replay.replay_exchange(
            exchange=source,
            actor=people["operator"],
            approval_request_id=str(wrong_approval.id),
        )

    redirect_source = _capture(
        engagement,
        method="GET",
        url=f"{local_replay_server}/redirect-out",
        request_body=b"",
        status_code=200,
        response_body=b"previous",
    )
    with pytest.raises(ToolPolicyViolation, match="Redirect blocked"):
        traffic_replay.replay_exchange(
            exchange=redirect_source, actor=people["operator"]
        )
    blocked_invocation = ToolInvocation.objects.filter(
        tool_id="traffic.replay", status=ToolInvocation.Status.BLOCKED
    ).order_by("-started_at").first()
    assert blocked_invocation is not None
    assert any(
        decision.get("allowed") is False
        and decision.get("stage") == "redirect"
        for decision in blocked_invocation.egress_audit["decisions"]
    )
    assert TrafficExchange.objects.filter(engagement=engagement).count() == 2


@pytest.mark.django_db(transaction=True)
def test_tampered_bound_traffic_evidence_blocks_finding_confirmation(
    engagement, people, metis_repos
):
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    exchange = _capture(
        engagement,
        method="GET",
        url="https://app.traffic.local/proof",
        request_body=b"",
        status_code=200,
        response_headers={"Content-Type": "text/plain"},
        response_body=b"proof-body",
        storage=storage,
    )
    finding = finding_services.create_finding(
        engagement=engagement,
        actor=people["lead"],
        data={"title": "Tampered proof", "severity": "HIGH"},
    )
    traffic_services.bind_finding(
        exchange=exchange,
        finding=finding,
        actor=people["reviewer"],
        role=TrafficFindingBinding.Role.VALIDATION,
        note="Bound proof.",
    )
    path = storage.base_dir / exchange.response_evidence.storage_ref
    path.write_bytes(b"swapped-body")
    finding_services.transition_finding(
        finding=finding,
        actor=people["lead"],
        to_status=Finding.Status.VALIDATING,
        rationale="Begin validation.",
    )
    with pytest.raises(Exception) as excinfo:
        finding_services.transition_finding(
            finding=finding,
            actor=people["reviewer"],
            to_status=Finding.Status.CONFIRMED,
            rationale="Confirm from tampered evidence.",
        )
    assert "linked validation evidence" in str(excinfo.value)


@pytest.mark.django_db(transaction=True)
def test_executor_recording_proxy_captures_cli_http_traffic(
    engagement, people, metis_repos, settings, local_replay_server, monkeypatch
):
    import http.client
    from urllib.parse import urlsplit

    from apps.engagements.models import ScopeRule
    from apps.gitstore.catalog import LoadedArtifact
    from runtime.tools import traffic_proxy
    from runtime.tools.executor import ToolExecutor, ToolInvocationRequest
    from runtime.tools.sandbox import SandboxResult

    monkeypatch.setattr(traffic_proxy, "EgressPolicy", _AllowLocalPolicy)
    settings.METIS_TRAFFIC_RECORDING_ENABLED = True
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.DOMAIN,
        pattern="inscope.example.test",
        added_by=people["lead"],
    )

    class _Catalog:
        def load_tools(self):
            return {
                "fake-http": LoadedArtifact(
                    artifact_id="fake-http",
                    version="1.0.0",
                    relative_path="tools/fake-http.yaml",
                    git_commit_hash="b" * 40,
                    data={
                        "id": "fake-http",
                        "version": "1.0.0",
                        "name": "Fake HTTP tool",
                        "kind": "cli",
                        "description": "Deterministic HTTP fixture tool.",
                        "requires_scope_check": True,
                        "requires_approval": False,
                        "execution": {
                            "command": ["fake-http"],
                            "allowed_args": [],
                            "isolation": "local",
                            "env_allowlist": [],
                            "timeout_seconds": 10,
                            "max_output_bytes": 4096,
                        },
                    },
                )
            }

    class _ProxyUsingSandbox:
        def __init__(self):
            self.specs = []

        def run(self, spec):
            self.specs.append(spec)
            proxy = urlsplit(spec.env["HTTP_PROXY"])
            connection = http.client.HTTPConnection(
                proxy.hostname, proxy.port, timeout=5
            )
            connection.request(
                "GET",
                f"{local_replay_server}/final?token=executor-query-secret",
                headers={"Authorization": "Bearer executor-secret"},
            )
            response = connection.getresponse()
            body = response.read()
            connection.close()
            assert response.status == 200
            assert body == b"final-body"
            return SandboxResult(0, b"tool output", b"", False)

    engagement.allowed_tools = ["fake-http"]
    engagement.save(update_fields=["allowed_tools"])
    sandbox = _ProxyUsingSandbox()
    executor = ToolExecutor(
        engagement,
        catalog=_Catalog(),
        evidence_storage=LocalEvidenceStorage(base_dir=metis_repos["evidence"]),
    )
    executor.local_sandbox = sandbox
    result = executor.execute(
        ToolInvocationRequest(
            tool_id="fake-http", targets=["https://inscope.example.test/"]
        )
    )
    assert result.exit_code == 0
    assert sandbox.specs[0].env["HTTP_PROXY"].startswith("http://127.0.0.1:")

    deadline = time.time() + 3
    exchange = None
    while time.time() < deadline:
        exchange = TrafficExchange.objects.filter(
            engagement=engagement,
            source=TrafficExchange.Source.PROXY,
            tool_invocation_id=result.invocation_id,
            path="/final",
        ).first()
        if exchange is not None:
            break
        time.sleep(0.05)
    assert exchange is not None
    assert exchange.tool_id == "fake-http"
    assert exchange.request_headers["Authorization"] == "[REDACTED]"
    assert "executor-query-secret" not in exchange.url
    assert "[REDACTED" in exchange.url
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    assert storage.read_bytes(exchange.response_evidence.storage_ref) == b"final-body"


class _IncompleteFrameHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path.startswith("/malformed-length"):
            body = b"malformed-partial-body"
            self.wfile.write(
                b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: not-a-number\r\n\r\n" + body
            )
            self.wfile.flush()
            return
        if self.path.startswith("/short-body"):
            body = b"short-partial-body"
            self.wfile.write(
                b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: 4096\r\n\r\n" + body
            )
            self.wfile.flush()
            return
        self.send_response(404)
        self.end_headers()


@pytest.mark.django_db(transaction=True)
def test_recording_proxy_marks_malformed_and_incomplete_response_captures(
    engagement, people, metis_repos, monkeypatch
):
    import http.client

    from runtime.tools import traffic_proxy
    from runtime.tools.traffic_proxy import RecordingProxyServer

    class _AllowingPolicy:
        def __init__(self, engagement):
            self.engagement = engagement

        def validate_or_raise(self, url, stage="proxy"):
            return None

    monkeypatch.setattr(traffic_proxy, "EgressPolicy", _AllowingPolicy)
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _IncompleteFrameHandler)
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    thread.start()
    upstream_port = upstream.server_address[1]

    try:
        with RecordingProxyServer(engagement) as proxy:
            for path, expected_body in (
                ("/malformed-length", b"malformed-partial-body"),
                ("/short-body", b"short-partial-body"),
            ):
                connection = http.client.HTTPConnection(
                    proxy.host, proxy.port, timeout=5
                )
                connection.request("GET", f"http://127.0.0.1:{upstream_port}{path}")
                response = connection.getresponse()
                assert response.status == 200
                assert response.read() == expected_body
                connection.close()

            deadline = time.time() + 5
            exchanges = {}
            while time.time() < deadline:
                for exchange in TrafficExchange.objects.filter(
                    engagement=engagement, source=TrafficExchange.Source.PROXY
                ):
                    exchanges[exchange.path] = exchange
                if {"/malformed-length", "/short-body"} <= set(exchanges):
                    break
                time.sleep(0.05)
            assert {"/malformed-length", "/short-body"} <= set(exchanges)

            malformed = exchanges["/malformed-length"]
            assert malformed.metadata["response_incomplete"] is True
            assert (
                malformed.metadata["response_incomplete_reason"]
                == "malformed_content_length"
            )
            assert malformed.metadata["response_bytes_received"] == len(
                b"malformed-partial-body"
            )
            assert malformed.metadata["response_expected_length"] is None
            assert "Content-Length" in malformed.metadata["response_read_error"]
            assert malformed.capture_error
            malformed_prov = malformed.response_evidence.provenance
            assert malformed_prov["body_incomplete"] is True
            assert malformed_prov["incomplete_reason"] == "malformed_content_length"
            assert malformed_prov["bytes_received"] == len(b"malformed-partial-body")
            assert malformed_prov["expected_length"] is None
            assert "Content-Length" in malformed_prov["read_error"]
            storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
            assert (
                storage.read_bytes(malformed.response_evidence.storage_ref)
                == b"malformed-partial-body"
            )

            short = exchanges["/short-body"]
            assert short.metadata["response_incomplete"] is True
            assert short.metadata["response_incomplete_reason"] == "incomplete_read"
            assert short.metadata["response_bytes_received"] == len(
                b"short-partial-body"
            )
            assert short.metadata["response_expected_length"] == 4096
            assert "Content-Length mismatch" in short.metadata["response_read_error"]
            short_prov = short.response_evidence.provenance
            assert short_prov["body_incomplete"] is True
            assert short_prov["expected_length"] == 4096
            assert short_prov["bytes_received"] == len(b"short-partial-body")
            assert "Content-Length mismatch" in short_prov["read_error"]
            assert (
                storage.read_bytes(short.response_evidence.storage_ref)
                == b"short-partial-body"
            )

            client = APIClient()
            client.force_authenticate(user=people["observer"])
            detail = client.get(
                f"/api/engagements/traffic-eng/traffic/{short.id}/"
            )
            assert detail.status_code == 200
            assert detail.data["response_incomplete"] is True
            assert detail.data["response_incomplete_reason"] == "incomplete_read"
            assert detail.data["response_bytes_received"] == len(b"short-partial-body")
            assert detail.data["response_expected_length"] == 4096
            assert "Content-Length mismatch" in detail.data["response_read_error"]
    finally:
        upstream.shutdown()
        upstream.server_close()


def test_incomplete_capture_metadata_provenance_reports_and_confirmation_gate(
    engagement, people, metis_repos, settings
):
    from apps.reports import services as report_services

    exchange = _capture(
        engagement,
        method="GET",
        url="https://app.traffic.local/ftp/",
        request_body=b"",
        status_code=200,
        response_headers={"Content-Type": "text/plain"},
        response_body=b"partial",
        response_incomplete_reason="incomplete_read",
        response_expected_length=100,
        response_bytes_received=7,
        response_read_error="IncompleteRead: expected 100 bytes, received 7",
        metadata={"response_incomplete": True, "response_body_incomplete": True},
    )
    assert exchange.metadata["response_incomplete"] is True
    assert exchange.metadata["response_incomplete_reason"] == "incomplete_read"
    assert exchange.metadata["response_bytes_received"] == 7
    assert exchange.metadata["response_expected_length"] == 100
    assert "IncompleteRead" in exchange.metadata["response_read_error"]
    provenance = exchange.response_evidence.provenance
    assert provenance["body_incomplete"] is True
    assert provenance["incomplete_reason"] == "incomplete_read"
    assert provenance["bytes_received"] == 7
    assert provenance["expected_length"] == 100
    assert "IncompleteRead" in provenance["read_error"]

    item = report_services._evidence_provenance(exchange.response_evidence)
    assert item["capture_incomplete"] is True
    assert item["capture_incomplete_reason"] == "incomplete_read"
    assert item["capture_bytes_received"] == 7
    assert item["capture_expected_length"] == 100
    rendered = report_services._render_evidence([item])
    assert "Capture incomplete" in rendered
    assert "incomplete_read" in rendered
    assert "expected length 100" in rendered

    finding = finding_services.create_finding(
        engagement=engagement,
        actor=people["lead"],
        data={"title": "Partial response proof", "severity": "MEDIUM"},
    )
    finding_services.transition_finding(
        finding=finding,
        actor=people["lead"],
        to_status=Finding.Status.VALIDATING,
        rationale="Begin validation.",
    )
    traffic_services.bind_finding(
        exchange=exchange,
        finding=finding,
        actor=people["reviewer"],
        role=TrafficFindingBinding.Role.VALIDATION,
        note="Bound incomplete exchange.",
    )
    for artifact in (exchange.request_evidence, exchange.response_evidence):
        if artifact is not None and artifact.requires_review:
            evidence_services.review_artifact_findings(
                artifact=artifact,
                actor=people["reviewer"],
                decision="ACKNOWLEDGED",
                rationale="Reviewed synthetic incomplete fixture.",
            )
    with pytest.raises(Exception) as excinfo:
        finding_services.transition_finding(
            finding=finding,
            actor=people["reviewer"],
            to_status=Finding.Status.CONFIRMED,
            rationale="Attempted confirmation from partial response.",
        )
    assert "linked validation evidence" in str(excinfo.value)


def test_publish_finding_auto_binds_discovery_traffic_and_applies_review_gate(
    engagement, people
):
    import uuid

    from apps.agents import autonomy
    from apps.agents.models import AgentRun
    from apps.engagements.models import ScopeRule
    from apps.tasks.models import Task

    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.URL_PREFIX,
        pattern="http://192.0.2.10:3000",
        added_by=people["lead"],
    )
    discovered = _capture(
        engagement,
        method="GET",
        url="http://192.0.2.10:3000/api/Feedbacks",
        request_body=b"",
        status_code=200,
        response_headers={"Content-Type": "application/json"},
        response_body=json.dumps(
            {"data": [{"comment": "contact jane.doe@example.test"}]}
        ),
    )
    unrelated = _capture(
        engagement,
        method="GET",
        url="http://192.0.2.10:3000/api/Other",
        request_body=b"",
        status_code=200,
        response_headers={"Content-Type": "application/json"},
        response_body=json.dumps({"data": [{"email": "other@example.test"}]}),
    )
    assert discovered.response_evidence.requires_review is True
    task = Task.objects.create(
        engagement=engagement,
        title="Web discovery",
        assigned_agent="web-testing-agent",
        status=Task.Status.COMPLETED,
    )
    run = AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="web-testing-agent",
        status=AgentRun.Status.COMPLETED,
        correlation_id=uuid.uuid4(),
    )
    output = {
        "evidence_refs": [discovered.response_evidence.storage_ref],
        "tool_invocation_ids": [],
        "structured_output": {
            "summary": "Discovered unauthenticated feedback exposure",
            "proposed_findings": [
                {
                    "title": "Unauthenticated feedback exposure",
                    "description": "Feedback records are readable without authentication.",
                    "severity": "HIGH",
                    "confidence": "HIGH",
                    "url": "http://192.0.2.10:3000/api/Feedbacks",
                    "method": "GET",
                }
            ],
        },
    }
    created = autonomy.publish_run_findings(run=run, output=output)
    assert len(created) == 1
    finding = created[0]
    binding = TrafficFindingBinding.objects.get(
        engagement=engagement, finding=finding
    )
    assert binding.exchange_id == discovered.id
    assert binding.role == TrafficFindingBinding.Role.PRIMARY
    assert binding.bound_by is None
    assert binding.bound_by_name == "web-testing-agent"
    assert str(run.id) in binding.note
    assert not TrafficFindingBinding.objects.filter(
        engagement=engagement, finding=finding, exchange=unrelated
    ).exists()
    linked = evidence_services.linked_artifact_ids_for_finding(finding)
    assert str(discovered.response_evidence_id) in linked
    assert str(unrelated.response_evidence_id) not in linked

    # Replays are idempotent and do not duplicate bindings or audit events.
    again = autonomy.publish_run_findings(run=run, output=output)
    assert [item.id for item in again] == [finding.id]
    assert TrafficFindingBinding.objects.filter(
        engagement=engagement, finding=finding
    ).count() == 1
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.TRAFFIC_BOUND,
        target_id=str(binding.id),
    ).count() == 1

    # The #82 confirmation gate now sees the unreviewed discovery capture.
    finding_services.transition_finding(
        finding=finding,
        actor=people["reviewer"],
        to_status=Finding.Status.VALIDATING,
        rationale="Begin validation.",
    )
    with pytest.raises(ValidationError) as pending:
        finding_services.transition_finding(
            finding=finding,
            actor=people["reviewer"],
            to_status=Finding.Status.CONFIRMED,
            rationale="Attempt confirmation before reviewing discovery evidence.",
        )
    assert "sensitive-data review" in str(pending.value)
    assert str(discovered.response_evidence_id) in str(pending.value)

    evidence_services.review_artifact_findings(
        artifact=discovered.response_evidence,
        actor=people["reviewer"],
        decision="ACKNOWLEDGED",
        rationale="Authorized assessment fixture; retain original with audit.",
    )
    confirmed = finding_services.transition_finding(
        finding=finding,
        actor=people["reviewer"],
        to_status=Finding.Status.CONFIRMED,
        rationale="Confirmed after resolving review for auto-bound traffic evidence.",
    )
    assert confirmed.status == Finding.Status.CONFIRMED


def test_publish_finding_proposal_evidence_refs_select_only_referenced_exchange(
    engagement, people
):
    import uuid

    from apps.agents import autonomy
    from apps.agents.models import AgentRun
    from apps.engagements.models import ScopeRule
    from apps.tasks.models import Task

    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.URL_PREFIX,
        pattern="http://192.0.2.10:3000",
        added_by=people["lead"],
    )
    first = _capture(
        engagement,
        method="GET",
        url="http://192.0.2.10:3000/api/Users",
        request_body=b"",
        status_code=200,
        response_headers={"Content-Type": "application/json"},
        response_body=json.dumps({"data": [{"email": "first@example.test"}]}),
    )
    second = _capture(
        engagement,
        method="GET",
        url="http://192.0.2.10:3000/api/Products",
        request_body=b"",
        status_code=200,
        response_headers={"Content-Type": "application/json"},
        response_body=json.dumps({"data": [{"name": "product"}]}),
    )
    task = Task.objects.create(
        engagement=engagement,
        title="Web discovery",
        assigned_agent="web-testing-agent",
        status=Task.Status.COMPLETED,
    )
    run = AgentRun.objects.create(
        engagement=engagement,
        task=task,
        agent_id="web-testing-agent",
        status=AgentRun.Status.COMPLETED,
        correlation_id=uuid.uuid4(),
    )
    output = {
        "evidence_refs": [
            first.response_evidence.storage_ref,
            second.response_evidence.storage_ref,
        ],
        "structured_output": {
            "summary": "User listing exposed",
            "proposed_findings": [
                {
                    "title": "Exposed user listing",
                    "severity": "HIGH",
                    "confidence": "HIGH",
                    "url": "http://192.0.2.10:3000/api/Users",
                    "method": "GET",
                    "response_ref": first.response_evidence.storage_ref,
                }
            ],
        },
    }
    created = autonomy.publish_run_findings(run=run, output=output)
    assert len(created) == 1
    finding = created[0]
    bindings = list(
        TrafficFindingBinding.objects.filter(engagement=engagement, finding=finding)
    )
    assert [binding.exchange_id for binding in bindings] == [first.id]
    assert bindings[0].role == TrafficFindingBinding.Role.PRIMARY
    assert finding.metadata["evidence_refs"] == sorted(
        [first.response_evidence.storage_ref, second.response_evidence.storage_ref]
    )
