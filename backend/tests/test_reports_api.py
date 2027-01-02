import hashlib
import json

import pytest
from apps.engagements.models import Engagement, EngagementAuditEvent, EngagementMembership
from apps.events.models import Event
from apps.evidence import services as evidence_services
from apps.evidence.models import EvidenceArtifact, EvidenceScanFinding
from apps.evidence.storage import LocalEvidenceStorage
from apps.findings.models import Finding
from apps.reports.models import Report
from apps.reports.services import report_export_safety
from apps.traffic import services as traffic_services
from apps.traffic.models import TrafficFindingBinding
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    return {
        name: User.objects.create_user(
            username=name, password="pw", email=f"{name}@example.test"
        )
        for name in ("lead", "operator", "reviewer", "observer", "outsider", "staff")
    }


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="report-eng",
        name="Report Engagement",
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


@pytest.fixture
def client():
    return APIClient()


def _finding(engagement, people, title, status=Finding.Status.CONFIRMED):
    return Finding.objects.create(
        engagement=engagement,
        title=title,
        description=f"{title} description",
        severity=Finding.Severity.HIGH,
        confidence=Finding.Confidence.MEDIUM,
        status=status,
        reported_by=people["operator"],
        reported_by_name="operator",
        reviewed_by=people["reviewer"] if status == Finding.Status.CONFIRMED else None,
        reviewed_at=None,
        validation_rationale="Reproduced with controlled request." if status == Finding.Status.CONFIRMED else "",
    )


def _evidence(engagement, finding_id, ref, text="status=200 OK"):
    return EvidenceArtifact.objects.create(
        engagement=engagement,
        finding_id=finding_id,
        artifact_type=EvidenceArtifact.ArtifactType.HTTP_RESPONSE,
        media_type="text/plain; charset=utf-8",
        storage_ref=ref,
        sha256=hashlib.sha256(text.encode()).hexdigest(),
        size_bytes=len(text.encode()),
        classification=EvidenceArtifact.Classification.SENSITIVE,
        redaction_status=EvidenceArtifact.RedactionStatus.REDACTED,
        provenance={"source": "manual"},
    )


@pytest.fixture
def report_data(engagement, people):
    confirmed = _finding(engagement, people, "SQL injection in search")
    non_confirmed = _finding(engagement, people, "Unconfirmed candidate", Finding.Status.NEW)
    linked = _evidence(engagement, confirmed.id, "evidence-report-eng/linked", "status=500")
    unlinked = _evidence(engagement, None, "evidence-report-eng/unlinked", "orphan")
    return {
        "confirmed": confirmed,
        "non_confirmed": non_confirmed,
        "linked": linked,
        "unlinked": unlinked,
    }


def _generate(client, user, template="TECHNICAL", title=None, slug="report-eng"):
    client.force_authenticate(user=user)
    payload = {"template": template}
    if title is not None:
        payload["title"] = title
    return client.post(f"/api/engagements/{slug}/reports/", payload, format="json")


def _release_report(client, people, report_id, slug="report-eng"):
    base = f"/api/engagements/{slug}/reports/{report_id}"
    client.force_authenticate(user=people["lead"])
    submitted = client.post(f"{base}/submit-review/", {"rationale": "Ready."}, format="json")
    assert submitted.status_code == 200, submitted.data
    client.force_authenticate(user=people["reviewer"])
    reviewed = client.post(
        f"{base}/review/",
        {"decision": "APPROVE", "rationale": "Verified report."},
        format="json",
    )
    assert reviewed.status_code == 200, reviewed.data
    client.force_authenticate(user=people["lead"])
    released = client.post(
        f"{base}/release/",
        {"rationale": "Approved for distribution."},
        format="json",
    )
    assert released.status_code == 200, released.data
    return released


class TestReportListAndPermissions:
    def test_list_empty_and_roles(self, client, people, engagement):
        client.force_authenticate(user=people["lead"])
        response = client.get("/api/engagements/report-eng/reports/")
        assert response.status_code == 200
        assert response.data == []

        for role_name in ("operator", "reviewer", "observer"):
            client.force_authenticate(user=people[role_name])
            assert client.get("/api/engagements/report-eng/reports/").status_code == 200

        client.force_authenticate(user=people["outsider"])
        assert client.get("/api/engagements/report-eng/reports/").status_code == 404

    def test_generate_permissions_and_retrieval(self, client, people, engagement, report_data, metis_repos):
        created = _generate(client, people["lead"])
        assert created.status_code == 201, created.data
        report_id = created.data["id"]
        detail_url = f"/api/engagements/report-eng/reports/{report_id}/"

        for role_name in ("operator", "reviewer", "observer"):
            client.force_authenticate(user=people[role_name])
            assert client.get(detail_url).status_code == 200

        client.force_authenticate(user=people["outsider"])
        assert client.get(detail_url).status_code == 404

        for role_name in ("reviewer", "observer"):
            response = _generate(client, people[role_name])
            assert response.status_code == 403, (role_name, response.data)

        operator_generated = _generate(client, people["operator"])
        assert operator_generated.status_code == 201, operator_generated.data


class TestReportGeneration:
    def test_generates_snapshot_from_confirmed_findings_and_linked_evidence(
        self, client, people, engagement, report_data, metis_repos
    ):
        response = _generate(client, people["lead"], title="Acme Technical Report")
        assert response.status_code == 201, response.data
        data = response.data
        assert data["title"] == "Acme Technical Report"
        assert data["template"] == "TECHNICAL"
        assert data["status"] == "GENERATED"
        assert data["generated_by"] == "lead"
        assert data["finding_count"] == 1
        assert data["evidence_count"] == 1
        assert len(data["source_hash"]) == 64
        assert len(data["sha256"]) == 64
        assert len(data["manifest_sha256"]) == 64
        assert len(data["git_commit_hash"]) == 40
        assert data["git_path"].endswith("/report.md")
        assert data["manifest_path"].endswith("/manifest.json")
        assert data["html_path"].endswith("/report.html")
        assert data["pdf_path"].endswith("/report.pdf")
        assert data["template_version"] == "1.0.0"
        assert len(data["template_commit_hash"]) == 40
        assert data["template_path"] == "report-templates/technical.yaml"
        assert len(data["template_sha256"]) == 64

        report = Report.objects.get(id=data["id"])
        report_md = (metis_repos["git"] / report.git_path).read_text()
        manifest_text = (metis_repos["git"] / report.manifest_path).read_text()
        manifest = json.loads(manifest_text)

        assert hashlib.sha256(report_md.encode()).hexdigest() == report.sha256
        assert hashlib.sha256(manifest_text.encode()).hexdigest() == report.manifest_sha256
        assert "SQL injection in search" in report_md
        assert "Unconfirmed candidate" not in report_md
        assert str(report_data["unlinked"].id) not in report_md
        assert str(report_data["linked"].id) in report_md
        assert manifest["schema_version"] == 1
        assert manifest["report_id"] == str(report.id)
        assert manifest["source_hash"] == data["source_hash"]
        assert len(manifest["findings"]) == 1
        assert manifest["findings"][0]["id"] == str(report_data["confirmed"].id)
        assert len(manifest["evidence"]) == 1
        assert manifest["evidence"][0]["id"] == str(report_data["linked"].id)
        assert manifest["evidence"][0]["sha256"] == report_data["linked"].sha256
        assert manifest_text in report_md
        assert manifest["template_provenance"]["version"] == "1.0.0"
        assert manifest["template_provenance"]["commit_hash"] == data["template_commit_hash"]
        assert manifest["template_provenance"]["path"] == "report-templates/technical.yaml"
        html_text = (metis_repos["git"] / report.html_path).read_text()
        pdf_text = (metis_repos["git"] / report.pdf_path).read_text()
        assert "<!DOCTYPE html>" in html_text
        assert "SQL injection in search" in html_text
        assert pdf_text.startswith("%PDF-1.4")
        assert "%%EOF" in pdf_text
        assert hashlib.sha256(html_text.encode()).hexdigest() == report.html_sha256
        assert hashlib.sha256(pdf_text.encode()).hexdigest() == report.pdf_sha256

        # Audit and persisted collaboration event.
        audit = EngagementAuditEvent.objects.get(
            engagement=engagement,
            action=EngagementAuditEvent.Action.REPORT_GENERATED,
            target_id=str(report.id),
        )
        assert audit.actor == people["lead"]
        assert audit.details["sha256"] == report.sha256
        events = Event.objects.filter(
            engagement=engagement, event_type="report.generated"
        )
        assert events.count() == 1
        assert events.first().payload["report_id"] == str(report.id)

    def test_templates_custom_title_and_reproducible_source_hash(
        self, client, people, engagement, report_data, metis_repos
    ):
        first = _generate(client, people["lead"], "EXECUTIVE", "Board Summary")
        second = _generate(client, people["operator"], "EXECUTIVE", "Board Summary")
        assert first.status_code == 201 and second.status_code == 201
        assert first.data["template"] == "EXECUTIVE"
        assert first.data["title"] == "Board Summary"
        assert first.data["source_hash"] == second.data["source_hash"]
        assert first.data["id"] != second.data["id"]

        first_report = Report.objects.get(id=first.data["id"])
        first_md = (metis_repos["git"] / first_report.git_path).read_text()
        assert "Executive Summary: Board Summary" in first_md
        assert "Key Findings" in first_md
        assert "SQL injection in search" in first_md

        default_title = _generate(client, people["lead"], "TECHNICAL")
        assert default_title.status_code == 201
        assert default_title.data["title"] == "report-eng – Technical Report"

    def test_invalid_template_rejected(
        self, client, people, engagement, metis_repos
    ):
        response = _generate(client, people["lead"], "UNSUPPORTED")
        assert response.status_code == 400
        assert "template" in response.data
        assert Report.objects.count() == 0


class TestReportExport:
    def test_export_markdown_json_html_pdf_with_integrity_headers(
        self, client, people, engagement, report_data, metis_repos
    ):
        created = _generate(client, people["lead"])
        report_id = created.data["id"]
        base = f"/api/engagements/report-eng/reports/{report_id}/export/"

        client.force_authenticate(user=people["lead"])
        # Export is blocked until explicit review and release.
        blocked = client.get(base + "?format=markdown")
        assert blocked.status_code == 409
        assert blocked.json()["status"] == "GENERATED"

        _release_report(client, people, report_id)
        client.force_authenticate(user=people["lead"])
        markdown = client.get(base + "?format=markdown")
        assert markdown.status_code == 200
        assert markdown["Content-Type"].startswith("text/markdown")
        assert markdown["Content-Disposition"] == f'attachment; filename="report_{report_id}.md"'
        content = markdown.content.decode()
        assert hashlib.sha256(content.encode()).hexdigest() == markdown["X-Content-SHA256"]
        assert content.startswith("# ")
        assert "## Provenance manifest" in content

        manifest = client.get(base + "?format=json")
        assert manifest.status_code == 200
        assert manifest["Content-Type"].startswith("application/json")
        assert manifest["Content-Disposition"] == f'attachment; filename="manifest_{report_id}.json"'
        body = json.loads(manifest.content.decode())
        assert body["report_id"] == report_id
        assert body["engagement_slug"] == "report-eng"
        assert body["source_hash"] == created.data["source_hash"]

        html = client.get(base + "?format=html")
        assert html.status_code == 200
        assert html["Content-Type"].startswith("text/html")
        assert html["Content-Disposition"] == f'attachment; filename="report_{report_id}.html"'
        html_text = html.content.decode()
        assert "<!DOCTYPE html>" in html_text
        assert "SQL injection in search" in html_text
        assert hashlib.sha256(html_text.encode()).hexdigest() == html["X-Content-SHA256"]

        pdf = client.get(base + "?format=pdf")
        assert pdf.status_code == 200
        assert pdf["Content-Type"].startswith("application/pdf")
        assert pdf["Content-Disposition"] == f'attachment; filename="report_{report_id}.pdf"'
        assert pdf.content.startswith(b"%PDF-1.4")
        assert hashlib.sha256(pdf.content).hexdigest() == pdf["X-Content-SHA256"]

        invalid = client.get(base + "?format=xml")
        assert invalid.status_code == 400

    def test_export_requires_report_capability(
        self, client, people, engagement, report_data, metis_repos
    ):
        created = _generate(client, people["lead"])
        _release_report(client, people, created.data["id"])
        url = f"/api/engagements/report-eng/reports/{created.data['id']}/export/"
        for role_name in ("reviewer", "observer"):
            client.force_authenticate(user=people[role_name])
            response = client.get(url)
            assert response.status_code == 403, (role_name, response.data)
        client.force_authenticate(user=people["operator"])
        assert client.get(url).status_code == 200

    def test_export_detects_tampered_git_artifact(
        self, client, people, engagement, report_data, metis_repos
    ):
        created = _generate(client, people["lead"])
        _release_report(client, people, created.data["id"])
        report = Report.objects.get(id=created.data["id"])
        base = f"/api/engagements/report-eng/reports/{report.id}/export/"

        report_file = metis_repos["git"] / report.git_path
        report_file.write_text(report_file.read_text() + "\nTAMPERED\n")
        client.force_authenticate(user=people["lead"])
        response = client.get(base + "?format=markdown")
        assert response.status_code == 409
        assert "integrity" in response.json()["detail"].lower()

        manifest_file = metis_repos["git"] / report.manifest_path
        manifest_file.write_text("{}")
        response = client.get(base + "?format=json")
        assert response.status_code == 409

        report_file.unlink()
        response = client.get(base + "?format=markdown")
        assert response.status_code == 404


def _capture_traffic(engagement, **overrides):
    payload = {
        "engagement": engagement,
        "method": "GET",
        "url": "https://app.report.local/api/feedbacks",
        "status_code": 200,
        "reason_phrase": "OK",
        "request_headers": {"Accept": "application/json"},
        "response_headers": {"Content-Type": "text/plain"},
        "response_body": "partial-response-body",
        "source": "TOOL",
        "tool_id": "mcp.fetch",
        "tool_version": "1.0.0",
        "metadata": {},
    }
    payload.update(overrides)
    return traffic_services.capture_exchange(**payload)


def _mark_redacted(*artifacts):
    EvidenceArtifact.objects.filter(
        id__in=[artifact.id for artifact in artifacts if artifact is not None]
    ).update(redaction_status=EvidenceArtifact.RedactionStatus.REDACTED)


class TestReportTrafficBoundEvidence:
    def test_report_includes_deduped_traffic_bound_evidence_and_incomplete_metadata(
        self, client, people, engagement, report_data, metis_repos
    ):
        confirmed = report_data["confirmed"]
        second = _finding(engagement, people, "Second confirmed finding")

        # Bound HTTP evidence has finding_id=NULL; include request + response
        # and bind the exchange to two confirmed findings.
        exchange = _capture_traffic(
            engagement,
            request_body=b"probe=1",
            response_body=b"short-partial-body",
            response_incomplete_reason="incomplete_read",
            response_expected_length=4096,
            response_bytes_received=len(b"short-partial-body"),
            response_read_error="IncompleteRead: expected 4096 bytes, received 18",
        )
        _mark_redacted(exchange.request_evidence, exchange.response_evidence)
        traffic_services.bind_finding(
            exchange=exchange,
            finding=confirmed,
            actor=people["reviewer"],
            role=TrafficFindingBinding.Role.VALIDATION,
            note="Validation reproduction.",
        )
        traffic_services.bind_finding(
            exchange=exchange,
            finding=second,
            actor=people["reviewer"],
            role=TrafficFindingBinding.Role.SUPPORTING,
        )

        # Also reference one artifact both directly and through a traffic
        # binding; it must appear only once in report provenance.
        duplicate_exchange = _capture_traffic(
            engagement,
            url="https://app.report.local/api/feedbacks/1",
            response_body=b"direct-and-bound",
        )
        _mark_redacted(duplicate_exchange.response_evidence)
        EvidenceArtifact.objects.filter(
            id=duplicate_exchange.response_evidence_id
        ).update(finding_id=confirmed.id)
        traffic_services.bind_finding(
            exchange=duplicate_exchange,
            finding=confirmed,
            actor=people["reviewer"],
            role=TrafficFindingBinding.Role.SUPPORTING,
        )

        response = _generate(client, people["lead"])
        assert response.status_code == 201, response.data
        report = Report.objects.get(id=response.data["id"])
        expected_ids = {
            str(report_data["linked"].id),
            str(exchange.request_evidence_id),
            str(exchange.response_evidence_id),
            str(duplicate_exchange.response_evidence_id),
        }
        assert report.evidence_count == 4
        evidence_items = report.metadata["evidence"]
        assert {item["id"] for item in evidence_items} == expected_ids
        assert len(evidence_items) == len(expected_ids)

        response_item = next(
            item
            for item in evidence_items
            if item["id"] == str(exchange.response_evidence_id)
        )
        assert response_item["finding_id"] is None
        assert response_item["capture_incomplete"] is True
        assert response_item["capture_incomplete_reason"] == "incomplete_read"
        assert response_item["capture_expected_length"] == 4096
        assert {
            (binding["finding_id"], binding["role"])
            for binding in response_item["traffic_bindings"]
        } == {
            (str(confirmed.id), TrafficFindingBinding.Role.VALIDATION),
            (str(second.id), TrafficFindingBinding.Role.SUPPORTING),
        }
        duplicate_item = next(
            item
            for item in evidence_items
            if item["id"] == str(duplicate_exchange.response_evidence_id)
        )
        assert duplicate_item["finding_id"] == str(confirmed.id)
        assert len(duplicate_item["traffic_bindings"]) == 1

        report_md = (metis_repos["git"] / report.git_path).read_text()
        assert str(exchange.request_evidence_id) in report_md
        assert str(exchange.response_evidence_id) in report_md
        assert str(duplicate_exchange.response_evidence_id) in report_md
        assert "Traffic binding: VALIDATION" in report_md
        assert "Traffic binding: SUPPORTING" in report_md
        assert "Capture incomplete" in report_md
        assert "incomplete_read" in report_md
        assert report_export_safety(report)[0] is True

    def test_report_excludes_unsafe_traffic_bound_evidence_from_export(
        self, client, people, engagement, report_data, metis_repos
    ):
        confirmed = report_data["confirmed"]
        exchange = _capture_traffic(
            engagement,
            response_body=b"super-secret-traffic-token-98765",
            response_headers={"Content-Type": "text/plain"},
        )
        artifact = exchange.response_evidence
        EvidenceArtifact.objects.filter(id=artifact.id).update(
            requires_review=True,
            redaction_status=EvidenceArtifact.RedactionStatus.REDACTED,
        )
        traffic_services.bind_finding(
            exchange=exchange,
            finding=confirmed,
            actor=people["reviewer"],
            role=TrafficFindingBinding.Role.VALIDATION,
        )

        response = _generate(client, people["lead"])
        assert response.status_code == 201, response.data
        report = Report.objects.get(id=response.data["id"])
        assert str(artifact.id) in {
            item["id"] for item in report.metadata["excluded_unsafe_evidence"]
        }
        assert str(artifact.id) not in {
            item["id"] for item in report.metadata["evidence"]
        }
        report_md = (metis_repos["git"] / report.git_path).read_text()
        assert str(artifact.id) not in report_md
        assert "super-secret-traffic-token-98765" not in report_md
        safe, unsafe = report_export_safety(report)
        assert safe is False
        assert any(
            item["id"] == str(artifact.id)
            and item["reason"] == "sensitive-data review required"
            for item in unsafe
        )


class TestReportEvidencePreparation:
    def test_prepare_derivatives_and_regenerate_report_with_safe_evidence(
        self, client, people, engagement, metis_repos
    ):
        storage = LocalEvidenceStorage(base_dir=metis_repos["evidence"])
        confirmed = _finding(engagement, people, "Evidence workflow finding")
        clean = evidence_services.create_evidence_artifact(
            engagement=engagement,
            text="GET /health HTTP/1.1\nstatus=200 OK\n",
            media_type="text/plain; charset=utf-8",
            classification=EvidenceArtifact.Classification.INTERNAL,
            finding_id=confirmed.id,
            captured_by=people["lead"],
            storage=storage,
        )
        assert clean.redaction_status == EvidenceArtifact.RedactionStatus.ORIGINAL
        assert clean.scan_status == EvidenceArtifact.ScanStatus.CLEAN
        secret_text = (
            "Authorization: Bearer super-secret-report-token-12345\n"
            "status=401\n"
        )
        flagged = evidence_services.create_evidence_artifact(
            engagement=engagement,
            text=secret_text,
            media_type="text/plain; charset=utf-8",
            classification=EvidenceArtifact.Classification.SENSITIVE,
            finding_id=confirmed.id,
            captured_by=people["lead"],
            storage=storage,
        )
        assert flagged.redaction_status == EvidenceArtifact.RedactionStatus.ORIGINAL
        assert flagged.requires_review is True

        created = _generate(client, people["lead"])
        assert created.status_code == 201, created.data
        assert created.data["evidence_count"] == 0
        report = Report.objects.get(id=created.data["id"])
        excluded = {item["id"]: item for item in report.metadata["excluded_unsafe_evidence"]}
        assert set(excluded) == {str(clean.id), str(flagged.id)}
        assert excluded[str(clean.id)]["reason"] == "unredacted original"
        assert excluded[str(flagged.id)]["reason"] == "sensitive-data review required"
        assert excluded[str(clean.id)]["action"] == "create_redacted_derivative"
        assert excluded[str(clean.id)]["can_auto_prepare"] is True
        assert excluded[str(clean.id)]["resolved"] is False
        assert report_export_safety(report)[0] is False

        client.force_authenticate(user=people["operator"])
        readiness = client.get("/api/engagements/report-eng/reports/evidence/readiness/")
        assert readiness.status_code == 200, readiness.data
        assert readiness.data["linked_evidence_count"] == 2
        assert readiness.data["safe_evidence_count"] == 0
        assert readiness.data["unresolved_evidence_count"] == 2
        assert readiness.data["auto_preparable_count"] == 2
        assert readiness.data["ready"] is False
        assert {
            item["id"] for item in readiness.data["excluded_evidence"]
        } == {str(clean.id), str(flagged.id)}
        assert any("Prepare 2" in step for step in readiness.data["next_steps"])

        # Reviewers cannot prepare evidence derivatives.
        client.force_authenticate(user=people["reviewer"])
        assert (
            client.post(
                "/api/engagements/report-eng/reports/evidence/prepare/",
                {},
                format="json",
            ).status_code
            == 403
        )

        client.force_authenticate(user=people["operator"])
        prepared = client.post(
            "/api/engagements/report-eng/reports/evidence/prepare/",
            {},
            format="json",
        )
        assert prepared.status_code == 200, prepared.data
        assert len(prepared.data["created_derivatives"]) == 2
        assert prepared.data["blocked"] == []
        assert prepared.data["readiness"]["ready"] is True
        assert prepared.data["readiness"]["safe_evidence_count"] == 2
        assert prepared.data["readiness"]["unresolved_evidence_count"] == 0
        derivative_ids = {
            item["derivative_id"] for item in prepared.data["created_derivatives"]
        }
        assert len(derivative_ids) == 2

        clean.refresh_from_db()
        flagged.refresh_from_db()
        assert clean.redaction_status == EvidenceArtifact.RedactionStatus.ORIGINAL
        assert flagged.redaction_status == EvidenceArtifact.RedactionStatus.ORIGINAL
        assert storage.read_bytes(clean.storage_ref) == (
            b"GET /health HTTP/1.1\nstatus=200 OK\n"
        )
        assert storage.read_bytes(flagged.storage_ref) == secret_text.encode()
        assert not flagged.scan_findings.filter(
            status=EvidenceScanFinding.Status.OPEN
        ).exists()
        derivatives = list(
            EvidenceArtifact.objects.filter(id__in=derivative_ids).order_by("id")
        )
        assert {item.derived_from_id for item in derivatives} == {
            clean.id,
            flagged.id,
        }
        assert all(
            item.redaction_status == EvidenceArtifact.RedactionStatus.REDACTED
            for item in derivatives
        )
        assert all(
            item.provenance["redaction"]["source_artifact_id"]
            == str(item.derived_from_id)
            for item in derivatives
        )
        assert all(
            b"super-secret-report-token-12345"
            not in storage.read_bytes(item.storage_ref)
            for item in derivatives
        )
        assert Event.objects.filter(
            engagement=engagement, event_type="report.evidence_prepared"
        ).exists()

        # The old snapshot remains unsafe until it is regenerated.
        assert report_export_safety(report)[0] is False
        regenerated = client.post(
            f"/api/engagements/report-eng/reports/{report.id}/regenerate/",
            {},
            format="json",
        )
        assert regenerated.status_code == 201, regenerated.data
        assert regenerated.data["evidence_count"] == 2
        assert {
            item["id"] for item in regenerated.data["metadata"]["evidence"]
        } == derivative_ids
        assert all(
            item.get("derived_from") in {str(clean.id), str(flagged.id)}
            for item in regenerated.data["metadata"]["evidence"]
        )
        resolved_excluded = {
            item["id"]: item
            for item in regenerated.data["metadata"]["excluded_unsafe_evidence"]
        }
        assert resolved_excluded[str(clean.id)]["resolved"] is True
        assert resolved_excluded[str(clean.id)]["resolved_by_derivative_id"] in derivative_ids
        assert resolved_excluded[str(flagged.id)]["resolved"] is True
        new_report = Report.objects.get(id=regenerated.data["id"])
        assert report_export_safety(new_report)[0] is True
        report_md = (metis_repos["git"] / new_report.git_path).read_text()
        assert "super-secret-report-token-12345" not in report_md
        assert "Derived from" in report_md
        for derivative_id in derivative_ids:
            assert derivative_id in report_md

    def test_traffic_bound_prepared_derivative_keeps_binding_provenance(
        self, client, people, engagement, metis_repos
    ):
        confirmed = _finding(engagement, people, "Traffic workflow finding")
        exchange = _capture_traffic(
            engagement,
            request_body=b"probe=1",
            response_body=b"status=200 OK",
            response_headers={"Content-Type": "text/plain"},
        )
        traffic_services.bind_finding(
            exchange=exchange,
            finding=confirmed,
            actor=people["reviewer"],
            role=TrafficFindingBinding.Role.VALIDATION,
        )
        client.force_authenticate(user=people["operator"])
        readiness = client.get("/api/engagements/report-eng/reports/evidence/readiness/")
        assert readiness.status_code == 200
        assert readiness.data["linked_evidence_count"] == 2
        assert readiness.data["auto_preparable_count"] == 2

        prepared = client.post(
            "/api/engagements/report-eng/reports/evidence/prepare/",
            {},
            format="json",
        )
        assert prepared.status_code == 200, prepared.data
        assert prepared.data["readiness"]["ready"] is True
        derivative_ids = {
            item["derivative_id"] for item in prepared.data["created_derivatives"]
        }
        response_derivative_ids = set()
        for source_id in (
            exchange.request_evidence_id,
            exchange.response_evidence_id,
        ):
            derivative = EvidenceArtifact.objects.get(
                derived_from_id=source_id,
                redaction_status=EvidenceArtifact.RedactionStatus.REDACTED,
            )
            response_derivative_ids.add(str(derivative.id))
        assert derivative_ids == response_derivative_ids

        generated = _generate(client, people["lead"])
        assert generated.status_code == 201, generated.data
        report = Report.objects.get(id=generated.data["id"])
        assert report.evidence_count == 2
        assert {item["id"] for item in report.metadata["evidence"]} == derivative_ids
        for item in report.metadata["evidence"]:
            assert item["traffic_bindings"]
            assert item["traffic_bindings"][0]["finding_id"] == str(confirmed.id)
            assert item["traffic_bindings"][0]["role"] == (
                TrafficFindingBinding.Role.VALIDATION
            )
        assert all(
            item["resolved"] is True
            for item in report.metadata["excluded_unsafe_evidence"]
        )
        assert report_export_safety(report)[0] is True


class TestReportCrossEngagementIsolation:
    def test_reports_are_scoped_to_engagement(
        self, client, people, engagement, report_data, metis_repos
    ):
        created = _generate(client, people["lead"])
        other = Engagement.objects.create(
            slug="other-report-eng",
            name="Other",
            status=Engagement.Status.ACTIVE,
            created_by=people["lead"],
        )
        EngagementMembership.objects.create(
            engagement=other, user=people["operator"], role="OPERATOR"
        )
        client.force_authenticate(user=people["operator"])
        listed = client.get("/api/engagements/other-report-eng/reports/")
        assert listed.status_code == 200
        assert listed.data == []
        direct = client.get(
            f"/api/engagements/other-report-eng/reports/{created.data['id']}/"
        )
        assert direct.status_code == 404


class TestReportLifecycleAndVersioning:
    def test_review_release_lifecycle_permissions_and_audit(
        self, client, people, engagement, report_data, metis_repos
    ):
        created = _generate(client, people["lead"], title="Lifecycle Report")
        report_id = created.data["id"]
        base = f"/api/engagements/report-eng/reports/{report_id}"

        # Reviewer cannot generate/submit; operator cannot review; observer cannot export.
        client.force_authenticate(user=people["operator"])
        assert client.post(f"{base}/submit-review/", {}, format="json").status_code == 200
        assert client.post(f"{base}/review/", {"decision": "APPROVE"}, format="json").status_code == 403

        client.force_authenticate(user=people["reviewer"])
        requested = client.post(
            f"{base}/review/",
            {"decision": "REQUEST_CHANGES", "rationale": "Clarify impact."},
            format="json",
        )
        assert requested.status_code == 200, requested.data
        assert requested.data["status"] == "CHANGES_REQUESTED"
        assert requested.data["review_rationale"] == "Clarify impact."

        # Re-submit or regenerate then re-review. Operator resubmits.
        client.force_authenticate(user=people["operator"])
        resubmitted = client.post(
            f"{base}/submit-review/", {"rationale": "Impact clarified."}, format="json"
        )
        assert resubmitted.status_code == 200
        assert resubmitted.data["status"] == "IN_REVIEW"

        client.force_authenticate(user=people["reviewer"])
        approved = client.post(
            f"{base}/review/",
            {"decision": "APPROVE", "rationale": "Looks good."},
            format="json",
        )
        assert approved.status_code == 200, approved.data
        assert approved.data["status"] == "APPROVED"
        assert approved.data["reviewed_by"] == "reviewer"

        # Operator cannot release; reviewer can.
        client.force_authenticate(user=people["operator"])
        assert client.post(f"{base}/release/", {}, format="json").status_code == 403
        client.force_authenticate(user=people["reviewer"])
        released = client.post(
            f"{base}/release/",
            {"rationale": "Release for customer delivery."},
            format="json",
        )
        assert released.status_code == 200, released.data
        assert released.data["status"] == "RELEASED"
        assert released.data["released_by"] == "reviewer"
        assert released.data["released_at"] is not None

        audit_actions = set(
            EngagementAuditEvent.objects.filter(
                engagement=engagement, target_id=report_id
            ).values_list("action", flat=True)
        )
        assert {
            EngagementAuditEvent.Action.REPORT_GENERATED,
            EngagementAuditEvent.Action.REPORT_SUBMITTED,
            EngagementAuditEvent.Action.REPORT_REVIEWED,
            EngagementAuditEvent.Action.REPORT_RELEASED,
        }.issubset(audit_actions)
        release_audit = EngagementAuditEvent.objects.get(
            engagement=engagement,
            target_id=report_id,
            action=EngagementAuditEvent.Action.REPORT_RELEASED,
        )
        assert release_audit.actor == people["reviewer"]
        assert release_audit.details["status"] == "RELEASED"
        assert Event.objects.filter(
            engagement=engagement, event_type="report.released"
        ).exists()

        # Released status blocks repeat release and repeats are not possible.
        again = client.post(f"{base}/release/", {}, format="json")
        assert again.status_code == 400

    def test_template_failure_is_safe_and_does_not_create_report(
        self, client, people, engagement, report_data, metis_repos
    ):
        bad_template = metis_repos["git"] / "report-templates" / "technical.yaml"
        bad_template.write_text("id: TECHNICAL\nversion: bad\n", encoding="utf-8")
        response = _generate(client, people["lead"])
        assert response.status_code == 400
        assert "template" in response.data
        assert Report.objects.count() == 0
        assert str(metis_repos["git"]) not in response.data["template"]

    def test_diff_and_regeneration_track_newer_confirmed_findings(
        self, client, people, engagement, report_data, metis_repos
    ):
        first = _generate(client, people["lead"], title="Snapshot Report")
        assert first.status_code == 201
        report_id = first.data["id"]

        client.force_authenticate(user=people["lead"])
        diff_url = f"/api/engagements/report-eng/reports/{report_id}/diff/"
        unchanged = client.get(diff_url)
        assert unchanged.status_code == 200
        assert unchanged.data["has_changes"] is False
        assert unchanged.data["counts"]["findings_added"] == 0

        newer = _finding(engagement, people, "New confirmed SSRF")
        _evidence(engagement, newer.id, "evidence-report-eng/new", "status=200")

        changed = client.get(diff_url)
        assert changed.status_code == 200
        assert changed.data["has_changes"] is True
        assert changed.data["counts"]["findings_added"] == 1
        assert changed.data["counts"]["evidence_added"] == 1
        assert changed.data["findings"]["added"][0]["id"] == str(newer.id)
        assert changed.data["report_source_hash"] == first.data["source_hash"]
        assert changed.data["current_source_hash"] != first.data["source_hash"]

        regenerated = client.post(
            f"/api/engagements/report-eng/reports/{report_id}/regenerate/",
            {},
            format="json",
        )
        assert regenerated.status_code == 201, regenerated.data
        data = regenerated.data
        assert data["id"] != report_id
        assert data["regenerated_from"] == report_id
        assert data["template"] == "TECHNICAL"
        assert data["title"] == "Snapshot Report"
        assert data["finding_count"] == 2
        assert data["source_hash"] == changed.data["current_source_hash"]
        assert data["template_version"] == "1.0.0"
        assert data["metadata"]["regeneration_diff"]["has_changes"] is True
        assert data["metadata"]["regeneration_diff"]["counts"]["findings_added"] == 1
        assert EngagementAuditEvent.objects.filter(
            engagement=engagement,
            target_id=data["id"],
            action=EngagementAuditEvent.Action.REPORT_REGENERATED,
        ).exists()
        assert Event.objects.filter(
            engagement=engagement, event_type="report.regenerated"
        ).exists()

        # Regeneration requires generate capability.
        client.force_authenticate(user=people["reviewer"])
        denied = client.post(
            f"/api/engagements/report-eng/reports/{report_id}/regenerate/",
            {},
            format="json",
        )
        assert denied.status_code == 403

    def test_report_keyword_arguments_are_supported(
        self, engagement, people, report_data, metis_repos
    ):
        from apps.reports.services import (
            generate_report,
            release_report,
            review_report,
            submit_report_for_review,
        )

        report = generate_report(
            engagement=engagement,
            actor=people["lead"],
            template="EXECUTIVE",
            title="Direct Service Report",
        )
        report = submit_report_for_review(report=report, actor=people["lead"])
        report = review_report(
            report=report,
            actor=people["reviewer"],
            decision="APPROVE",
            rationale="Approved.",
        )
        report = release_report(
            report=report, actor=people["lead"], rationale="Release."
        )
        assert report.status == Report.Status.RELEASED
