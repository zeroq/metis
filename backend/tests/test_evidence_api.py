import base64
import hashlib
from pathlib import Path

import pytest
from apps.engagements.models import Engagement, EngagementMembership
from apps.evidence import services
from apps.evidence.models import EvidenceArtifact
from apps.evidence.storage import LocalEvidenceStorage
from django.contrib.auth import get_user_model
from rest_framework.exceptions import ValidationError as DRFValidationError
from rest_framework.test import APIClient

User = get_user_model()

pytestmark = pytest.mark.django_db


@pytest.fixture
def users():
    return {
        "lead": User.objects.create_user(username="lead"),
        "operator": User.objects.create_user(username="operator"),
        "observer": User.objects.create_user(username="observer"),
        "outsider": User.objects.create_user(username="outsider"),
        "staff": User.objects.create_user(username="staff", is_staff=True),
    }


@pytest.fixture
def engagement(users):
    eng = Engagement.objects.create(
        slug="evidence-eng",
        name="Evidence Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=users["lead"],
    )
    EngagementMembership.objects.create(
        engagement=eng, user=users["operator"], role="OPERATOR"
    )
    EngagementMembership.objects.create(
        engagement=eng, user=users["observer"], role="OBSERVER"
    )
    return eng


@pytest.fixture
def client():
    return APIClient()


def test_evidence_service_persists_metadata_and_derived_artifacts(engagement, metis_repos):
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    original = services.create_evidence_artifact(
        engagement=engagement,
        text="status=200 token=secret-value",
        media_type="text/plain; charset=utf-8",
        artifact_type=EvidenceArtifact.ArtifactType.HTTP_RESPONSE,
        classification=EvidenceArtifact.Classification.SENSITIVE,
        provenance={"source": "manual"},
        storage=storage,
    )
    assert original.sha256 == hashlib.sha256(b"status=200 token=secret-value").hexdigest()
    assert original.size_bytes == len(b"status=200 token=secret-value")
    assert original.redaction_status == EvidenceArtifact.RedactionStatus.ORIGINAL
    assert original.storage_ref.startswith("evidence-eng/")
    assert storage.read_bytes(original.storage_ref) == b"status=200 token=secret-value"

    with pytest.raises(DRFValidationError):
        services.create_evidence_artifact(
            engagement=engagement,
            text="derived",
            derived_from=original,
            derivation_reason="",
            storage=storage,
        )

    derived = services.create_evidence_artifact(
        engagement=engagement,
        text="status=200 token=[REDACTED]",
        media_type="text/plain; charset=utf-8",
        artifact_type=EvidenceArtifact.ArtifactType.HTTP_RESPONSE,
        derived_from=original,
        derivation_reason="Redacted credential before sharing.",
        storage=storage,
    )
    assert derived.derived_from_id == original.id
    assert derived.redaction_status == EvidenceArtifact.RedactionStatus.REDACTED
    assert derived.provenance == {}
    # Original bytes are untouched.
    assert storage.read_bytes(original.storage_ref) == b"status=200 token=secret-value"

    run_id = "22222222-2222-2222-2222-222222222222"
    agent_artifact = services.create_agent_output_artifact(
        engagement=engagement,
        agent_run_id=run_id,
        content="agent finished recon",
        captured_by=engagement.created_by,
        storage=storage,
    )
    assert agent_artifact.artifact_type == EvidenceArtifact.ArtifactType.LOG
    assert agent_artifact.capture_source == EvidenceArtifact.CaptureSource.AGENT
    assert str(agent_artifact.agent_run_id) == run_id
    assert agent_artifact.captured_by == engagement.created_by
    assert storage.read_bytes(agent_artifact.storage_ref) == b"agent finished recon"

    other = Engagement.objects.create(
        slug="other-eng", name="Other", created_by=engagement.created_by
    )
    with pytest.raises(DRFValidationError):
        services.create_evidence_artifact(
            engagement=other,
            text="cross engagement",
            derived_from=original,
            derivation_reason="not allowed",
            storage=storage,
        )


def test_evidence_service_validation(engagement, metis_repos):
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    with pytest.raises(DRFValidationError):
        services.create_evidence_artifact(engagement=engagement, storage=storage)
    with pytest.raises(DRFValidationError):
        services.create_evidence_artifact(
            engagement=engagement, text="x", media_type="not-a-media-type", storage=storage
        )
    with pytest.raises(DRFValidationError):
        services.create_evidence_artifact(
            engagement=engagement,
            text="x",
            artifact_type="NOPE",
            storage=storage,
        )
    with pytest.raises(DRFValidationError):
        services.create_evidence_artifact(
            engagement=engagement,
            text="x",
            provenance=["not", "a", "dict"],
            storage=storage,
        )


def test_evidence_api_capture_list_and_permissions(client, users, engagement, metis_repos):
    client.force_authenticate(user=users["operator"])
    created = client.post(
        "/api/engagements/evidence-eng/evidence/",
        {
            "text": "GET / HTTP/1.1 200 OK\n",
            "media_type": "text/plain; charset=utf-8",
            "artifact_type": "HTTP_RESPONSE",
            "classification": "SENSITIVE",
            "provenance": {"endpoint": "/", "status": 200},
            "finding_id": "11111111-1111-1111-1111-111111111111",
        },
        format="json",
    )
    assert created.status_code == 201, created.data
    body = created.data
    assert body["captured_by"] == "operator"
    assert body["capture_source"] == "HUMAN"
    assert body["sha256"] == hashlib.sha256(b"GET / HTTP/1.1 200 OK\n").hexdigest()
    assert body["size_bytes"] == len(b"GET / HTTP/1.1 200 OK\n")
    assert body["finding_id"] == "11111111-1111-1111-1111-111111111111"
    artifact_id = body["id"]

    listed = client.get("/api/engagements/evidence-eng/evidence/")
    assert listed.status_code == 200
    assert listed.data["count"] == 1
    assert listed.data["results"][0]["id"] == artifact_id

    client.force_authenticate(user=users["observer"])
    # Observers can read but cannot capture.
    assert client.get("/api/engagements/evidence-eng/evidence/").status_code == 200
    denied = client.post(
        "/api/engagements/evidence-eng/evidence/",
        {"text": "nope"},
        format="json",
    )
    assert denied.status_code == 403

    client.force_authenticate(user=users["outsider"])
    assert client.get("/api/engagements/evidence-eng/evidence/").status_code == 404

    client.force_authenticate(user=users["staff"])
    staff_created = client.post(
        "/api/engagements/evidence-eng/evidence/",
        {"content_base64": base64.b64encode(b"\x00\x01binary").decode()},
        format="json",
    )
    assert staff_created.status_code == 201
    assert staff_created.data["size_bytes"] == len(b"\x00\x01binary")


def test_evidence_api_rejects_invalid_input_and_is_append_only(client, users, engagement, metis_repos):
    client.force_authenticate(user=users["operator"])
    for payload in (
        {},
        {"text": "a", "content_base64": "YQ=="},
        {"content_base64": "not-base64!!"},
        {"text": "a", "media_type": "bogus"},
        {"text": "a", "provenance": "not-an-object"},
        {"text": "a", "artifact_type": "UNKNOWN"},
    ):
        response = client.post(
            "/api/engagements/evidence-eng/evidence/", payload, format="json"
        )
        assert response.status_code == 400, payload

    created = client.post(
        "/api/engagements/evidence-eng/evidence/", {"text": "original"}, format="json"
    )
    artifact_id = created.data["id"]
    for method in ("patch", "put", "delete"):
        response = getattr(client, method)(
            f"/api/engagements/evidence-eng/evidence/{artifact_id}/",
            {"text": "modified"} if method != "delete" else None,
            format="json",
        )
        assert response.status_code == 405, method

    # Derive endpoint creates a related artifact without altering the original.
    derived = client.post(
        "/api/engagements/evidence-eng/evidence/derive/",
        {
            "text": "[REDACTED]",
            "derived_from": artifact_id,
            "derivation_reason": "Remove sensitive value.",
        },
        format="json",
    )
    assert derived.status_code == 201, derived.data
    assert derived.data["derived_from"] == artifact_id
    assert derived.data["redaction_status"] == "REDACTED"

    missing_reason = client.post(
        "/api/engagements/evidence-eng/evidence/derive/",
        {"text": "x", "derived_from": artifact_id, "derivation_reason": " "},
        format="json",
    )
    assert missing_reason.status_code == 400


def test_evidence_integrity_verification_and_content(client, users, engagement, metis_repos):
    client.force_authenticate(user=users["lead"])
    created = client.post(
        "/api/engagements/evidence-eng/evidence/",
        {"text": "captured evidence", "media_type": "text/plain; charset=utf-8"},
        format="json",
    )
    assert created.status_code == 201, created.data
    artifact_id = created.data["id"]
    storage_ref = created.data["storage_ref"]

    verified = client.get(
        f"/api/engagements/evidence-eng/evidence/{artifact_id}/verify/"
    )
    assert verified.status_code == 200
    assert verified.data["valid"] is True
    assert verified.data["actual_sha256"] == created.data["sha256"]
    assert verified.data["last_verified_at"] is not None

    content = client.get(
        f"/api/engagements/evidence-eng/evidence/{artifact_id}/content/"
    )
    assert content.status_code == 200
    assert b"".join(content.streaming_content if content.streaming else [content.content]) == b"captured evidence"
    assert content["X-Content-Type-Options"] == "nosniff"

    # Tamper with the stored file; verification must fail and content must be withheld.
    path = Path(metis_repos["evidence"]) / storage_ref
    path.write_bytes(b"tampered evidence")
    tampered = client.get(
        f"/api/engagements/evidence-eng/evidence/{artifact_id}/verify/"
    )
    assert tampered.status_code == 200
    assert tampered.data["valid"] is False
    assert "SHA-256 mismatch" in tampered.data["reason"]
    assert (
        client.get(
            f"/api/engagements/evidence-eng/evidence/{artifact_id}/content/"
        ).status_code
        == 409
    )

    missing = Path(metis_repos["evidence"]) / storage_ref
    missing.unlink()
    gone = client.get(
        f"/api/engagements/evidence-eng/evidence/{artifact_id}/verify/"
    )
    assert gone.data["valid"] is False
