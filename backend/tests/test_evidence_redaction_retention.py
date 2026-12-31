from datetime import timedelta
from pathlib import Path

import pytest
from apps.approvals import services as approval_services
from apps.approvals.models import ApprovalRequest
from apps.engagements.models import Engagement, EngagementAuditEvent, EngagementMembership
from apps.events.models import Event
from apps.evidence import services
from apps.evidence.models import (
    EvidenceArtifact,
    EvidencePurgeJob,
    EvidencePurgeRequest,
    EvidenceScanFinding,
)
from apps.evidence.storage import LocalEvidenceStorage
from apps.findings.models import Finding
from apps.reports.models import Report
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.exceptions import ValidationError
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
        slug="redaction-eng",
        name="Redaction Engagement",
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


SECRET_TEXT = (
    "GET /api/users HTTP/1.1\n"
    "Authorization: Bearer super-secret-token-12345\n"
    "proxy bearer standaloneToken12345\n"
    "Cookie: session=session-cookie-value; theme=dark\n"
    "password=hunter2\n"
    'api_key="AKIASECRETKEY123456"\n'
    "contact: jane.doe@example.test ssn 123-45-6789 card 4111 1111 1111 1111\n"
)


def test_capture_scans_secrets_and_pii_without_storing_raw_matches(engagement, metis_repos):
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    artifact = services.create_evidence_artifact(
        engagement=engagement,
        text=SECRET_TEXT,
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.SENSITIVE,
        storage=storage,
    )
    assert artifact.scan_status == EvidenceArtifact.ScanStatus.FLAGGED
    assert artifact.requires_review is True
    findings = list(artifact.scan_findings.all())
    rules = {item.rule_name for item in findings}
    assert {"AUTHORIZATION_HEADER", "COOKIE_HEADER", "SECRET_ASSIGNMENT", "BEARER_TOKEN", "EMAIL", "SSN", "CREDIT_CARD"}.issubset(rules)
    serialized = str(
        list(
            EvidenceScanFinding.objects.filter(artifact=artifact).values(
                "preview", "match_sha256", "suggested_replacement"
            )
        )
    )
    for secret in (
        "super-secret-token-12345",
        "session-cookie-value",
        "hunter2",
        "AKIASECRETKEY123456",
        "jane.doe@example.test",
        "123-45-6789",
        "4111 1111 1111 1111",
    ):
        assert secret not in serialized
    # Original bytes remain immutable and untouched.
    assert storage.read_bytes(artifact.storage_ref) == SECRET_TEXT.encode()


def test_custom_pattern_and_scan_toggle(engagement, metis_repos):
    engagement.evidence_policy = {
        **engagement.evidence_policy,
        "pii_patterns": [],
        "custom_patterns": [
            {"name": "PROJECT_CODE", "pattern": r"PROJ-\d{4}", "case_insensitive": True}
        ],
    }
    engagement.save(update_fields=["evidence_policy"])
    artifact = services.create_evidence_artifact(
        engagement=engagement,
        text="leaked proj-1234 reference",
        media_type="text/plain; charset=utf-8",
        storage=LocalEvidenceStorage(base_dir=metis_repos["evidence"]),
    )
    assert artifact.scan_findings.filter(rule_name="CUSTOM:PROJECT_CODE").exists()

    engagement.evidence_policy = {
        **engagement.evidence_policy,
        "scan_on_capture": False,
    }
    engagement.save(update_fields=["evidence_policy"])
    unscanned = services.create_evidence_artifact(
        engagement=engagement,
        text="unscanned jane@example.test",
        media_type="text/plain; charset=utf-8",
        storage=LocalEvidenceStorage(base_dir=metis_repos["evidence"]),
    )
    assert unscanned.scan_status == EvidenceArtifact.ScanStatus.NOT_SCANNED
    assert not unscanned.scan_findings.exists()


def test_default_content_and_redaction_lineage_keep_original_immutable(
    client, users, engagement, metis_repos
):
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    artifact = services.create_evidence_artifact(
        engagement=engagement,
        text=SECRET_TEXT,
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.SENSITIVE,
        captured_by=users["lead"],
        storage=storage,
    )
    client.force_authenticate(user=users["observer"])
    default = client.get(f"/api/engagements/redaction-eng/evidence/{artifact.id}/content/")
    assert default.status_code == 200
    body = default.content.decode()
    for secret in ("super-secret-token-12345", "hunter2", "jane.doe@example.test", "4111"):
        assert secret not in body
    assert "[REDACTED" in body
    assert default["X-Redaction-Status"] == "REDACTED"
    assert default["X-Redaction-By"] == "dynamic"
    # Default preview through API never returns original bytes.
    assert storage.read_bytes(artifact.storage_ref) == SECRET_TEXT.encode()

    # Observer cannot access original even with reason.
    denied = client.get(
        f"/api/engagements/redaction-eng/evidence/{artifact.id}/content/?original=true&reason=testing"
    )
    assert denied.status_code == 403

    # Create an explicit redacted derivative through API as operator.
    client.force_authenticate(user=users["operator"])
    derived_resp = client.post(
        f"/api/engagements/redaction-eng/evidence/{artifact.id}/redact/",
        {"derivation_reason": "Share with external reviewer."},
        format="json",
    )
    assert derived_resp.status_code == 201, derived_resp.data
    derivative_id = derived_resp.data["id"]
    derivative = EvidenceArtifact.objects.get(id=derivative_id)
    assert derivative.derived_from_id == artifact.id
    assert derivative.redaction_status == EvidenceArtifact.RedactionStatus.REDACTED
    assert derivative.provenance["redaction"]["source_artifact_id"] == str(artifact.id)
    assert derivative.provenance["redaction"]["source_sha256"] == artifact.sha256
    assert derivative.provenance["redaction"]["finding_count"] >= 1
    assert storage.read_bytes(artifact.storage_ref) == SECRET_TEXT.encode()
    assert storage.read_bytes(derivative.storage_ref) != SECRET_TEXT.encode()
    assert not artifact.scan_findings.filter(status=EvidenceScanFinding.Status.OPEN).exists()
    artifact.refresh_from_db()
    assert artifact.requires_review is False
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.EVIDENCE_REDACTED,
        target_id=str(artifact.id),
    ).exists()

    # Default content now uses the verified derivative.
    again = client.get(f"/api/engagements/redaction-eng/evidence/{artifact.id}/content/")
    assert again.status_code == 200
    assert again["X-Redaction-By"] == "derivative"
    assert again.content == storage.read_bytes(derivative.storage_ref)


def test_explicit_original_access_requires_authorized_reason_and_is_audited(
    client, users, engagement, metis_repos
):
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    artifact = services.create_evidence_artifact(
        engagement=engagement,
        text=SECRET_TEXT,
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.RESTRICTED,
        captured_by=users["lead"],
        storage=storage,
    )
    client.force_authenticate(user=users["lead"])
    url = f"/api/engagements/redaction-eng/evidence/{artifact.id}/content/"
    missing_reason = client.get(url + "?original=true")
    assert missing_reason.status_code == 400
    original = client.get(url + "?original=true&reason=Incident%20response")
    assert original.status_code == 200
    assert original.content == SECRET_TEXT.encode()
    assert original["X-Redaction-Status"] == "ORIGINAL"
    audit = EngagementAuditEvent.objects.get(
        engagement=engagement,
        action=EngagementAuditEvent.Action.EVIDENCE_ORIGINAL_ACCESSED,
        target_id=str(artifact.id),
    )
    assert audit.actor == users["lead"]
    assert "Incident response" in audit.rationale
    assert SECRET_TEXT not in str(audit.details)
    assert Event.objects.filter(engagement=engagement, event_type="evidence.original_accessed").exists()
    # Audit/event payloads never leak secrets.
    assert "super-secret-token-12345" not in str(audit.details)
    assert "super-secret-token-12345" not in str(
        Event.objects.filter(event_type__startswith="evidence.").values_list("payload", flat=True)
    )


def test_review_queue_lists_flagged_artifacts_and_reviews_findings(
    client, users, engagement, metis_repos
):
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    artifact = services.create_evidence_artifact(
        engagement=engagement,
        text=SECRET_TEXT,
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.SENSITIVE,
        captured_by=users["lead"],
        storage=storage,
    )
    client.force_authenticate(user=users["operator"])
    flagged = client.get(
        "/api/engagements/redaction-eng/evidence/", {"requires_review": "true"}
    )
    assert flagged.status_code == 200
    assert [item["id"] for item in flagged.data["results"]] == [str(artifact.id)]
    assert flagged.data["results"][0]["requires_review"] is True
    assert flagged.data["results"][0]["open_finding_count"] >= 1

    findings_resp = client.get(
        "/api/engagements/redaction-eng/evidence/findings/", {"status": "OPEN"}
    )
    assert findings_resp.status_code == 200
    assert len(findings_resp.data) >= 1
    finding_id = findings_resp.data[0]["id"]

    # False positive requires rationale.
    bad = client.post(
        f"/api/engagements/redaction-eng/evidence/findings/{finding_id}/review/",
        {"decision": "FALSE_POSITIVE", "rationale": ""},
        format="json",
    )
    assert bad.status_code == 400
    reviewed = client.post(
        f"/api/engagements/redaction-eng/evidence/findings/{finding_id}/review/",
        {"decision": "FALSE_POSITIVE", "rationale": "Synthetic test data."},
        format="json",
    )
    assert reviewed.status_code == 200, reviewed.data
    assert reviewed.data["status"] == "FALSE_POSITIVE"

    # Artifact-level review acknowledges remaining open findings.
    artifact_review = client.post(
        f"/api/engagements/redaction-eng/evidence/{artifact.id}/review/",
        {"decision": "ACKNOWLEDGED", "rationale": "Queued for redaction."},
        format="json",
    )
    assert artifact_review.status_code == 200, artifact_review.data
    assert artifact_review.data["open_finding_count"] == 0
    assert artifact_review.data["requires_review"] is False
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.EVIDENCE_REVIEWED,
        target_id=str(artifact.id),
    ).exists()


def test_retention_policy_legal_hold_and_approval_gated_purge(
    client, users, engagement, metis_repos
):
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    artifact = services.create_evidence_artifact(
        engagement=engagement,
        text="retention evidence",
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.SENSITIVE,
        captured_by=users["lead"],
        storage=storage,
    )
    # Not expired yet.
    client.force_authenticate(user=users["operator"])
    early = client.post(
        f"/api/engagements/redaction-eng/evidence/{artifact.id}/purge/",
        {"reason": "Too early"},
        format="json",
    )
    assert early.status_code == 409
    assert storage.read_bytes(artifact.storage_ref) == b"retention evidence"

    # Backdate beyond SENSITIVE retention (180 days) for expiry.
    EvidenceArtifact.objects.filter(pk=artifact.pk).update(
        created_at=timezone.now() - timedelta(days=181)
    )
    artifact.refresh_from_db()
    summary = client.get("/api/engagements/redaction-eng/evidence/retention/")
    assert summary.status_code == 200
    assert str(artifact.id) in summary.data["expired_artifact_ids"]

    # Legal hold blocks purge.
    hold_resp = client.post(
        f"/api/engagements/redaction-eng/evidence/{artifact.id}/legal-hold/",
        {"reason": "Litigation hold", "reference": "CASE-42"},
        format="json",
    )
    assert hold_resp.status_code == 201, hold_resp.data
    hold_id = hold_resp.data["id"]
    blocked = client.post(
        f"/api/engagements/redaction-eng/evidence/{artifact.id}/purge/",
        {"reason": "Retention elapsed"},
        format="json",
    )
    assert blocked.status_code == 409
    assert "legal hold" in blocked.json()["detail"].lower()
    assert storage.read_bytes(artifact.storage_ref) == b"retention evidence"
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.EVIDENCE_LEGAL_HOLD_PLACED,
        target_id=str(artifact.id),
    ).exists()

    released = client.post(
        f"/api/engagements/redaction-eng/evidence/legal-holds/{hold_id}/release/",
        {"reason": "Matter closed"},
        format="json",
    )
    assert released.status_code == 200, released.data
    assert released.data["active"] is False

    # Default policy requires approval; purge request returns 409 with approval.
    requested = client.post(
        f"/api/engagements/redaction-eng/evidence/{artifact.id}/purge/",
        {"reason": "Retention elapsed"},
        format="json",
    )
    assert requested.status_code == 409, requested.data
    approval_id = requested.json()["approval_id"]
    assert requested.json()["action_type"] == "EVIDENCE_PURGE"
    assert storage.read_bytes(artifact.storage_ref) == b"retention evidence"
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.EVIDENCE_PURGE_REQUESTED,
    ).exists()

    # Lead approves; approval auto-executes verified purge.
    approval = ApprovalRequest.objects.get(id=approval_id)
    approval_services.decide_approval_request(
        approval_request=approval,
        actor=users["lead"],
        decision="APPROVED",
        rationale="Authorized retention purge.",
    )
    artifact.refresh_from_db()
    assert artifact.purged_at is not None
    assert not (Path(metis_repos["evidence"]) / artifact.storage_ref).exists()
    assert artifact.sha256  # tombstone metadata remains
    assert EvidencePurgeRequest.objects.filter(
        artifact=artifact, status=EvidencePurgeRequest.Status.COMPLETED
    ).exists()
    assert EvidencePurgeJob.objects.filter(
        artifact=artifact, status=EvidencePurgeJob.Status.COMPLETED
    ).exists()
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.EVIDENCE_PURGED,
        target_id=str(artifact.id),
    ).exists()
    assert Event.objects.filter(engagement=engagement, event_type="evidence.purged").exists()
    gone = client.get(f"/api/engagements/redaction-eng/evidence/{artifact.id}/content/")
    assert gone.status_code == 410


def test_purge_fails_closed_on_integrity_anomaly_and_retention_batch_without_gate(
    client, users, engagement, metis_repos
):
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    tampered = services.create_evidence_artifact(
        engagement=engagement,
        text="tamper me",
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.PUBLIC,
        captured_by=users["lead"],
        storage=storage,
    )
    EvidenceArtifact.objects.filter(pk=tampered.pk).update(
        created_at=timezone.now() - timedelta(days=400)
    )
    path = Path(metis_repos["evidence"]) / tampered.storage_ref
    path.write_bytes(b"tampered bytes")
    client.force_authenticate(user=users["lead"])
    response = client.post(
        f"/api/engagements/redaction-eng/evidence/{tampered.id}/purge/",
        {"reason": "Retention elapsed"},
        format="json",
    )
    assert response.status_code == 409
    assert "integrity" in response.json()["detail"].lower()
    assert path.exists()  # fail closed, did not delete
    assert EvidencePurgeJob.objects.filter(
        artifact=tampered, status=EvidencePurgeJob.Status.FAILED
    ).exists()
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.EVIDENCE_PURGE_FAILED,
        target_id=str(tampered.id),
    ).exists()

    # With approval requirement disabled, batch retention purge executes.
    engagement.evidence_policy = {
        **engagement.evidence_policy,
        "purge_requires_approval": False,
    }
    engagement.save(update_fields=["evidence_policy"])
    eligible = services.create_evidence_artifact(
        engagement=engagement,
        text="expired eligible",
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.PUBLIC,
        captured_by=users["lead"],
        storage=storage,
    )
    EvidenceArtifact.objects.filter(pk=eligible.pk).update(
        created_at=timezone.now() - timedelta(days=400)
    )
    dry = client.post(
        "/api/engagements/redaction-eng/evidence/retention/run/",
        {"dry_run": True},
        format="json",
    )
    assert dry.status_code == 200, dry.data
    assert dry.data["dry_run"] is True
    assert str(eligible.id) in dry.data["expired_artifact_ids"]

    run = client.post(
        "/api/engagements/redaction-eng/evidence/retention/run/",
        {},
        format="json",
    )
    assert run.status_code == 200, run.data
    eligible.refresh_from_db()
    tampered.refresh_from_db()
    assert eligible.purged_at is not None
    assert tampered.purged_at is None  # anomaly still fails closed


def test_report_safe_export_blocks_restricted_unredacted_evidence_until_override(
    client, users, engagement, metis_repos
):
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    finding = Finding.objects.create(
        engagement=engagement,
        title="Restricted finding",
        description="Description with no raw secret.",
        severity=Finding.Severity.HIGH,
        confidence=Finding.Confidence.MEDIUM,
        status=Finding.Status.CONFIRMED,
        reported_by=users["operator"],
        reported_by_name="operator",
        reviewed_by=users["lead"],
        validation_rationale="Validated.",
    )
    restricted = services.create_evidence_artifact(
        engagement=engagement,
        text=SECRET_TEXT,
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.RESTRICTED,
        finding_id=finding.id,
        captured_by=users["lead"],
        storage=storage,
    )
    client.force_authenticate(user=users["lead"])
    generated = client.post(
        "/api/engagements/redaction-eng/reports/",
        {"template": "TECHNICAL"},
        format="json",
    )
    assert generated.status_code == 201, generated.data
    report_id = generated.data["id"]
    report = Report.objects.get(id=report_id)
    assert report.evidence_count == 0
    assert str(restricted.id) in str(report.metadata["excluded_unsafe_evidence"])
    report_md = (metis_repos["git"] / report.git_path).read_text()
    assert "super-secret-token-12345" not in report_md
    assert str(restricted.id) not in report_md

    base = f"/api/engagements/redaction-eng/reports/{report_id}"
    assert client.post(f"{base}/submit-review/", {"rationale": "Ready."}, format="json").status_code == 200
    assert client.post(f"{base}/review/", {"decision": "APPROVE", "rationale": "OK."}, format="json").status_code == 200
    assert client.post(f"{base}/release/", {"rationale": "Release."}, format="json").status_code == 200

    blocked = client.get(f"{base}/export/?format=markdown")
    assert blocked.status_code == 409
    payload = blocked.json()
    assert "safe-export" in payload["detail"].lower()
    approval_id = payload["approval_id"]
    assert payload["action_type"] == "REPORT_EXPORT_OVERRIDE"

    approval = ApprovalRequest.objects.get(id=approval_id)
    approval_services.decide_approval_request(
        approval_request=approval,
        actor=users["lead"],
        decision="APPROVED",
        rationale="Customer authorized restricted evidence report.",
    )
    exported = client.get(f"{base}/export/?format=markdown")
    assert exported.status_code == 200
    content = exported.content.decode()
    assert "super-secret-token-12345" not in content
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.REPORT_EXPORT_OVERRIDE_USED,
        target_id=report_id,
    ).exists()


def test_engagement_evidence_policy_validation_and_defaults(client, users, engagement):
    client.force_authenticate(user=users["lead"])
    updated = client.patch(
        "/api/engagements/redaction-eng/",
        {
            "evidence_policy": {
                **engagement.evidence_policy,
                "retention_days_by_classification": {
                    "PUBLIC": 10,
                    "INTERNAL": 20,
                    "SENSITIVE": 30,
                    "RESTRICTED": 5,
                },
            }
        },
        format="json",
    )
    assert updated.status_code == 200, updated.data
    assert updated.data["evidence_policy"]["retention_days_by_classification"]["RESTRICTED"] == 5
    bad = client.patch(
        "/api/engagements/redaction-eng/",
        {"evidence_policy": {"unknown_key": True}},
        format="json",
    )
    assert bad.status_code == 400
    bad_pattern = client.patch(
        "/api/engagements/redaction-eng/",
        {"evidence_policy": {"custom_patterns": [{"name": "bad", "pattern": "["}]}},
        format="json",
    )
    assert bad_pattern.status_code == 400


def test_flagged_artifact_mislabeled_redacted_still_serves_redacted_content_and_blocks_export(
    client, users, engagement, metis_repos
):
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    artifact = services.create_evidence_artifact(
        engagement=engagement,
        text=SECRET_TEXT,
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.SENSITIVE,
        redaction_status=EvidenceArtifact.RedactionStatus.REDACTED,
        captured_by=users["lead"],
        storage=storage,
    )
    assert artifact.scan_status == EvidenceArtifact.ScanStatus.FLAGGED
    assert artifact.requires_review is True
    safe, reason = services.artifact_export_safe(artifact)
    assert safe is False
    assert "review" in reason

    client.force_authenticate(user=users["observer"])
    response = client.get(
        f"/api/engagements/redaction-eng/evidence/{artifact.id}/content/"
    )
    assert response.status_code == 200
    assert response["X-Redaction-Status"] == "REDACTED"
    assert response["X-Redaction-By"] == "dynamic"
    body = response.content.decode()
    for secret in ("super-secret-token-12345", "hunter2", "jane.doe@example.test"):
        assert secret not in body
    # The list API never includes raw content or raw match values.
    listing = client.get("/api/engagements/redaction-eng/evidence/")
    assert listing.status_code == 200
    rendered = str(listing.data)
    for secret in ("super-secret-token-12345", "hunter2", "jane.doe@example.test"):
        assert secret not in rendered


def test_unreviewed_sensitive_evidence_blocks_finding_confirmation_until_resolved(
    users, engagement, metis_repos
):
    from apps.findings import services as finding_services
    from apps.findings.models import Finding

    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    finding = finding_services.create_finding(
        engagement=engagement,
        actor=users["lead"],
        data={"title": "Exposed secret", "severity": Finding.Severity.HIGH},
    )
    artifact = services.create_evidence_artifact(
        engagement=engagement,
        text=SECRET_TEXT,
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.SENSITIVE,
        finding_id=finding.id,
        storage=storage,
    )
    assert artifact.requires_review is True
    finding_services.transition_finding(
        finding=finding,
        actor=users["lead"],
        to_status=Finding.Status.VALIDATING,
        rationale="Validation started.",
    )
    with pytest.raises(ValidationError) as pending:
        finding_services.transition_finding(
            finding=finding,
            actor=users["lead"],
            to_status=Finding.Status.CONFIRMED,
            rationale="Evidence is flagged for review.",
        )
    assert "sensitive-data review" in str(pending.value)
    assert str(artifact.id) in str(pending.value)

    # Explicit review resolution clears the gate without mutating the original.
    services.review_artifact_findings(
        artifact=artifact,
        actor=users["lead"],
        decision="FALSE_POSITIVE",
        rationale="Synthetic fixture data.",
    )
    artifact.refresh_from_db()
    assert artifact.requires_review is False
    confirmed = finding_services.transition_finding(
        finding=finding,
        actor=users["lead"],
        to_status=Finding.Status.CONFIRMED,
        rationale="Confirmed after review resolution.",
    )
    assert confirmed.status == Finding.Status.CONFIRMED

    # A redacted derivative likewise resolves the gate for a second finding.
    second = finding_services.create_finding(
        engagement=engagement,
        actor=users["lead"],
        data={"title": "Exposed token", "severity": Finding.Severity.HIGH},
    )
    second_artifact = services.create_evidence_artifact(
        engagement=engagement,
        text=SECRET_TEXT,
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.SENSITIVE,
        finding_id=second.id,
        storage=storage,
    )
    finding_services.transition_finding(
        finding=second,
        actor=users["lead"],
        to_status=Finding.Status.VALIDATING,
        rationale="Validation started.",
    )
    with pytest.raises(ValidationError):
        finding_services.transition_finding(
            finding=second,
            actor=users["lead"],
            to_status=Finding.Status.CONFIRMED,
            rationale="Still pending redaction.",
        )
    services.create_redacted_derivative(
        artifact=second_artifact,
        actor=users["lead"],
        derivation_reason="Create safe derivative for validation.",
        storage=storage,
    )
    second_artifact.refresh_from_db()
    assert second_artifact.requires_review is False
    resolved = finding_services.transition_finding(
        finding=second,
        actor=users["lead"],
        to_status=Finding.Status.CONFIRMED,
        rationale="Confirmed after redaction resolution.",
    )
    assert resolved.status == Finding.Status.CONFIRMED


def test_denied_purge_approval_marks_request_denied_without_deleting_bytes(
    client, users, engagement, metis_repos
):
    storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
    artifact = services.create_evidence_artifact(
        engagement=engagement,
        text="retain until approval",
        media_type="text/plain; charset=utf-8",
        classification=EvidenceArtifact.Classification.SENSITIVE,
        captured_by=users["lead"],
        storage=storage,
    )
    EvidenceArtifact.objects.filter(pk=artifact.pk).update(
        created_at=timezone.now() - timedelta(days=181)
    )
    client.force_authenticate(user=users["operator"])
    requested = client.post(
        f"/api/engagements/redaction-eng/evidence/{artifact.id}/purge/",
        {"reason": "Retention elapsed"},
        format="json",
    )
    assert requested.status_code == 409
    approval = ApprovalRequest.objects.get(id=requested.json()["approval_id"])
    approval_services.decide_approval_request(
        approval_request=approval,
        actor=users["lead"],
        decision="DENIED",
        rationale="Preserve until customer confirmation.",
        constraints={},
    )
    purge_request = EvidencePurgeRequest.objects.get(artifact=artifact)
    assert purge_request.status == EvidencePurgeRequest.Status.DENIED
    assert storage.read_bytes(artifact.storage_ref) == b"retain until approval"
    artifact.refresh_from_db()
    assert artifact.purged_at is None
